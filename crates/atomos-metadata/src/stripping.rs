// SPDX-License-Identifier: Apache-2.0

//! The strip, the third of the operations (decision 0315 point 2): a
//! person leaves out classes; every form of every property of them goes,
//! with every carrier no model reads, whose bytes cannot be told, and no
//! byte of them stays in the file written. Each further image and each
//! thumbnail is stripped as a record of its own.

use crate::container::{Format, Part, jpeg};
use crate::exif::Ifd;
use crate::iptc::resources;
use crate::record::{
    Appended, DEEPEST_IMAGE, Error, Model, Record, is_text_form, is_unread, is_unread_resource,
};
use crate::semantic::{Class, Property, THUMBNAIL_RESOURCES};
use crate::tiff::Alone;

/// Whether `property` says how the content is shown -- its orientation,
/// its colour space -- so that a strip keeps it: leaving it out would
/// change the picture, not its metadata.
fn shows_the_content(property: Property) -> bool {
    matches!(property, Property::Orientation | Property::ColourSpace)
}

/// `record` with every form of every property of `classes` taken out, and
/// with them what [`Property::companions`] names; what shows the content
/// -- the orientation and the colour space -- stays. The blocks that do
/// not read go too, and every carrier no model reads, since what it holds
/// cannot be told and may be of any class: the application segments and
/// ancillary chunks, a PNG's texts of other keywords, Photoshop's resources
/// but those that show the content ([`resources::shows_the_content`]) and
/// the thumbnails -- its copies of EXIF and XMP among them -- and every
/// resource's name, a maker note, an image directory's private tags and
/// tags of another directory's forms, an EXIF entry of a kind no standard
/// defines, an EXIF directory where EXIF places none -- a GPS directory
/// pointed to from IFD1, a second pointer of a tag -- a piece of an EXIF
/// block no model reads -- a strip in a JPEG's IFD0 --
/// with its image directory where that is IFD1 or a TIFF's further page or
/// child image, whose entries describe the image the piece is: an
/// uncompressed thumbnail, a raw file's preview whose JPEG holds metadata
/// -- and a C2PA manifest, which the strip breaks besides. An image's own
/// attribute goes from every image directory, IFD1's and a TIFF's every
/// page's with IFD0's. Each further image a JPEG's Multi-Picture index
/// names, each thumbnail a strip of its class leaves, and each JPEG a
/// TIFF's image directory holds under `JPEGInterchangeFormat` is stripped
/// as a record of its own; one that does not read or whose strip is
/// refused goes, with its directory, and an EXIF thumbnail its strip grows
/// goes too: [`Record::held`] counts what it holds before the strip, not
/// that it goes.
/// What the record written holds of them is nothing: every block is
/// written anew from its model, padded with zeros. The media after the
/// picture that are no image -- a Motion Photo's video -- stay, named by
/// [`Record::held`].
///
/// # Errors
///
/// [`Error::Picture`] for a further image that does not read, or lies
/// deeper within further images than images are read,
/// [`Error::Overlaid`] for a TIFF's piece that lies over its metadata,
/// [`Error::Embedded`] for a TIFF's first image that is a JPEG holding
/// metadata the strip cannot take out,
/// [`Error::Unoriented`] for an EXIF block that does not read whose IFD0
/// table is cut short before an orientation,
/// [`Error::Iptc`] for an IIM digest the cryptography library refuses.
pub fn strip(record: &Record, classes: &[Class]) -> Result<Record, Error> {
    strip_at(record, classes, 0)
}

/// [`strip`] of an image `depth` images deep.
fn strip_at(record: &Record, classes: &[Class], depth: usize) -> Result<Record, Error> {
    let mut stripped = record.clone();
    let tiff = stripped.format == Format::Tiff;
    if let Some(exif) = stripped.exif.as_ref() {
        if let Some(tag) = exif.overlaid() {
            return Err(Error::Overlaid(tag));
        }
        // The image itself, a JPEG whose metadata no strip of it reaches:
        // a strip cannot leave it out.
        if let Some(tag) = exif.unread_first_piece(tiff) {
            return Err(Error::Embedded(tag));
        }
    }
    // An EXIF block that does not read is left out. Where its IFD0 table
    // is cut short before an orientation, the orientation the file asks for
    // cannot be told, and leaving the block out could turn the picture: the
    // strip is refused, the file unchanged (norms-r25-1).
    if stripped.exif.is_none() && stripped.orientation_alone == Some(Alone::Cut) {
        return Err(Error::Unoriented);
    }
    for property in Property::ALL {
        if classes.contains(&property.class()) && !shows_the_content(property) {
            for form in property.forms().iter().chain(property.companions()) {
                stripped.remove_form(*form);
            }
        }
    }
    strip_pictures(&mut stripped, classes, depth)?;
    strip_thumbnails(&mut stripped, classes, depth)?;
    // A PNG's text under a keyword no property is written in, Photoshop's
    // resources no model reads, a maker note, an image directory's private
    // tags, an entry of a kind no standard defines and a directory where
    // EXIF places none: no model reads them, so what they hold cannot be
    // told.
    for text in &mut stripped.texts {
        if text.text.is_some() && !is_text_form(&text.keyword) {
            text.text = None;
            text.changed = true;
        }
    }
    // A resource's name is such a carrier too: Photoshop leaves it empty.
    if let Some(section) = stripped.resources.as_mut() {
        section.blocks.retain(|block| !is_unread_resource(block));
        for block in &mut section.blocks {
            block.name.clear();
        }
    }
    if let Some(exif) = stripped.exif.as_mut() {
        exif.remove_unread(tiff, is_unread);
    }
    stripped.unreadable_left_out = true;
    // The orientation IFD0's table alone tells of an EXIF block that does
    // not read is written back, alone, where the block stood: a strip does
    // not turn the picture (norms-r25-1).
    if stripped.exif.is_none()
        && let Some(Alone::Told(value)) = stripped.orientation_alone
    {
        stripped.oriented_alone(value);
    }
    // So are the segments and chunks no model reads: what they hold cannot
    // be told either (a camera's own segment may hold the place). A C2PA
    // manifest is one too -- its assertions may hold EXIF's place, an
    // author, a thumbnail -- and a strip, changing the bytes it binds,
    // breaks it: a write leaves out a proof it breaks (decision 0315
    // point 1).
    stripped
        .left_out
        .extend([Part::Application, Part::Ancillary, Part::Provenance]);
    // Every model is written anew, so that no byte its block held beyond
    // its values -- a value no entry names any more, padding, a pad byte
    // of Photoshop's resources -- stays.
    for (held, model) in [
        (stripped.exif.is_some(), Model::Exif),
        (stripped.xmp.is_some(), Model::Xmp),
        (stripped.iim.is_some(), Model::Iim),
        (stripped.resources.is_some(), Model::Resources),
    ] {
        if held {
            stripped.changed.insert(model);
        }
    }
    // An IIM in Photoshop's resources that does not read is such a block,
    // and so is a digest of no IIM read, whose bytes say nothing: they go,
    // and the resources around them stay.
    if stripped.iim.is_none()
        && let Some(section) = stripped.resources.as_mut()
    {
        section
            .blocks
            .retain(|block| !matches!(block.id, resources::IPTC | resources::IPTC_DIGEST));
    }
    stripped.settle()?;
    Ok(stripped)
}

/// `stripped`'s thumbnails left by its strip -- EXIF's, a TIFF's image
/// JPEGs, Photoshop's and XMP's ([`Record::thumbnails`]) -- each stripped
/// of `classes` as a record of its own, and of its own derived copies,
/// which a thumbnail has no use for: so that no strip reaches deeper than
/// the thumbnail. A thumbnail that does not read, whose strip is refused,
/// or -- in Photoshop's resources -- without a frame to size its header
/// by, is a block that does not read: it goes, with its directory, its
/// resource or its structure; so does every thumbnail of an image `depth`
/// images deep that lies deeper than images are read, as [`Record::held`]
/// names it. An EXIF thumbnail its strip grew goes too, though
/// [`Record::held`] named only what it holds.
///
/// # Errors
///
/// [`Error::Embedded`] for a TIFF's first image, a JPEG that goes so.
fn strip_thumbnails(stripped: &mut Record, classes: &[Class], depth: usize) -> Result<(), Error> {
    let mut own = classes.to_vec();
    if !own.contains(&Class::Derived) {
        own.push(Class::Derived);
    }
    let stripped_jpeg = |thumbnail: &[u8]| -> Option<Vec<u8>> {
        if depth >= DEEPEST_IMAGE {
            return None;
        }
        let image = Record::read(thumbnail).ok()?;
        strip_at(&image, &own, depth + 1)
            .and_then(|stripped| stripped.written())
            .ok()
            .map(|written| written.bytes)
    };
    let tiff = stripped.format == Format::Tiff;
    let mut image_jpeg = stripped_jpeg;
    if tiff
        && let Some(exif) = stripped.exif.as_mut()
        && let Some(tag) = exif.set_image_jpegs(&mut image_jpeg)
    {
        return Err(Error::Embedded(tag));
    }
    if !tiff
        && let Some(exif) = stripped.exif.as_mut()
        && let Some(thumbnail) = exif.thumbnail().map(<[u8]>::to_vec)
    {
        // A thumbnail grown by its strip -- its XMP written anew, a digest
        // added -- could carry the block past its segment: it goes, as one
        // that does not read does.
        match stripped_jpeg(&thumbnail).filter(|jpeg| jpeg.len() <= thumbnail.len()) {
            Some(jpeg) => exif.set_thumbnail(&jpeg),
            None => {
                exif.remove_directory(Ifd::Thumbnail);
            }
        }
    }
    if let Some(section) = stripped.resources.as_mut() {
        section.blocks.retain_mut(|block| {
            if !THUMBNAIL_RESOURCES.contains(&block.id) {
                return true;
            }
            // One of raw pixels is kept as it is, one of any other format
            // goes with the resources no model reads.
            let Some(thumbnail) = resources::thumbnail(&block.data) else {
                return true;
            };
            // Its header written anew from the JPEG's frame: none of its
            // fields keeps a byte of its own.
            match stripped_jpeg(thumbnail).and_then(|jpeg| {
                let (width, height) = jpeg::frame_size(&jpeg)?;
                resources::jpeg_thumbnail(&jpeg, width, height)
            }) {
                Some(data) => {
                    block.data = data;
                    true
                }
                None => false,
            }
        });
    }
    if let Some(packet) = stripped.xmp.as_mut() {
        packet.replace_thumbnails(stripped_jpeg);
    }
    Ok(())
}

/// `stripped`'s further images, those a JPEG's Multi-Picture index names
/// after the picture, each stripped of `classes` as a record of its own, `depth`
/// images deep; the bytes between them -- a video, padding -- kept as they
/// are.
fn strip_pictures(stripped: &mut Record, classes: &[Class], depth: usize) -> Result<(), Error> {
    if stripped.left_out.contains(&Part::Trailer) {
        return Ok(());
    }
    let Some(places) = stripped.further_pictures() else {
        return Ok(());
    };
    let Some(trailer) = stripped
        .layout
        .all(Part::Trailer)
        .next()
        .map(|region| region.range.clone())
    else {
        return Ok(());
    };
    let mut written = Vec::new();
    let mut pictures = Vec::new();
    let mut at = trailer.start;
    for place in places {
        if place.start < at || place.end > trailer.end || depth >= DEEPEST_IMAGE {
            return Err(Error::Picture(place.start));
        }
        written.extend_from_slice(&stripped.source[at..place.start]);
        let image = Record::read(&stripped.source[place.clone()])
            .map_err(|_| Error::Picture(place.start))?;
        let bytes = strip_at(&image, classes, depth + 1)?.written()?.bytes;
        pictures.push(written.len()..written.len() + bytes.len());
        written.extend_from_slice(&bytes);
        at = place.end;
    }
    written.extend_from_slice(&stripped.source[at..trailer.end]);
    stripped.appended = Some(Appended {
        trailer: written,
        pictures,
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use crate::container::{Format, Part, jpeg};
    use crate::exif::{Exif, Ifd};
    use crate::iptc::{self, resources};
    use crate::operations::tests::{
        ARTIST, ASCII, EXPOSURE_TIME, LATITUDE_REFERENCE, MAKE, PIXEL_WIDTH, UNDEFINED, iim,
        jpeg_file, multi_picture, resolution, resources_segment, text, xmp_segment,
    };
    use crate::semantic::{Class, Property, Value};
    use crate::tiff::{self, Entry, Order};
    use crate::xmp;
    use crate::{Error, Record, edit, strip};

    /// A JPEG of an EXIF block made by hand, big-endian, whose IFD0 says it
    /// holds `count` entries and holds `entries`, each a tag, a kind, a
    /// count and the four bytes of its value or offset.
    fn exif_by_hand(count: u16, entries: &[(u16, u16, u32, u32)]) -> Vec<u8> {
        let mut block = b"MM\0*\0\0\0\x08".to_vec();
        block.extend_from_slice(&count.to_be_bytes());
        for (tag, kind, number, value) in entries {
            for bytes in [
                &tag.to_be_bytes()[..],
                &kind.to_be_bytes(),
                &number.to_be_bytes(),
            ] {
                block.extend_from_slice(bytes);
            }
            block.extend_from_slice(&value.to_be_bytes());
        }
        block.extend_from_slice(&0_u32.to_be_bytes());
        jpeg_file(&[jpeg::exif_segment(&block).expect("a segment")])
    }

    /// TIFF 6.0's orientation, one SHORT of 6 (turned a quarter right),
    /// its value in the first two bytes of the field.
    const TURNED: (u16, u16, u32, u32) = (0x0112, 3, 1, 6 << 16);

    /// A maker's text of a hundred bytes laid past the end of the block:
    /// an entry that breaks it.
    const BROKEN: (u16, u16, u32, u32) = (MAKE, ASCII, 100, 0xffff_0000);

    /// Verifies: REQ-METADATA-17. Technique: partition. Oracle: specification.
    /// A broken entry before or after the orientation keeps the EXIF block
    /// from reading, not its orientation: read from IFD0's table alone, shown,
    /// and written back alone by a strip, which leaves the block out; a
    /// broken orientation entry itself names none, and the picture is shown
    /// upright, as before the strip (norms-r25-1).
    #[test]
    fn a_broken_entry_beside_the_orientation_neither_hides_nor_strips_it() {
        let turned = crate::Orientation::of_exif(6).expect("an orientation");
        for (entries, shown) in [
            (vec![BROKEN, TURNED], turned),
            (vec![TURNED, BROKEN], turned),
            (
                vec![(0x0112, 3, 3, 0xffff_0000)],
                crate::Orientation::UPRIGHT,
            ),
        ] {
            let count = u16::try_from(entries.len()).expect("a count");
            let record = Record::read(&exif_by_hand(count, &entries)).expect("a record");
            assert!(record.exif.is_none(), "{entries:?}");
            assert_eq!(record.orientation(), shown, "{entries:?}");
            let written = strip(&record, &[Class::Personal])
                .and_then(|stripped| stripped.written())
                .expect("stripped")
                .bytes;
            let stripped = Record::read(&written).expect("read again");
            assert!(stripped.unreadable().is_empty(), "{entries:?}");
            assert_eq!(stripped.orientation(), shown, "{entries:?}");
            let held: Vec<u16> = stripped
                .exif
                .iter()
                .flat_map(|exif| exif.structure().chain.iter())
                .flat_map(|directory| directory.entries.iter().map(|entry| entry.tag))
                .collect();
            let expected: &[u16] = if shown == turned { &[0x0112] } else { &[] };
            assert_eq!(held, expected, "{entries:?}");
        }
    }

    /// Verifies: REQ-METADATA-17. Technique: boundary. Oracle: specification.
    /// An IFD0 table cut short before any orientation, in a block that does
    /// not read, leaves the orientation the file asks for untold: the strip
    /// is refused, the file unchanged, where leaving the block out could
    /// turn the picture (norms-r25-1).
    #[test]
    fn a_table_cut_before_its_orientation_is_not_stripped() {
        let record = Record::read(&exif_by_hand(3, &[BROKEN])).expect("a record");
        assert!(record.exif.is_none());
        assert!(matches!(
            strip(&record, &[Class::Personal]),
            Err(Error::Unoriented)
        ));
        // Cut after it, the orientation is told, and kept.
        let record = Record::read(&exif_by_hand(3, &[TURNED])).expect("a record");
        let written = strip(&record, &[Class::Personal])
            .and_then(|stripped| stripped.written())
            .expect("stripped")
            .bytes;
        assert_eq!(
            Record::read(&written).expect("read again").orientation(),
            crate::Orientation::of_exif(6).expect("an orientation")
        );
    }

    /// A baseline frame header (ITU-T T.81, B.2.2) of one pixel of one
    /// component.
    fn frame() -> Vec<u8> {
        vec![0xff, 0xc0, 0, 11, 8, 0, 1, 0, 1, 1, 1, 0x11, 0]
    }

    /// Verifies: REQ-METADATA-17, REQ-METADATA-20. Technique: boundary. Oracle: specification.
    /// Images within images are read eight deep, each depth a frame of the
    /// stack: a thumbnail of an image eight deep is named unread and goes
    /// with a strip, and a further image nine deep is named unread and
    /// refused.
    #[test]
    fn images_within_images_are_read_and_stripped_eight_deep() {
        let thumbnail = jpeg_file(&[frame(), city_segment("Kiel")]);
        let innermost =
            jpeg_file(&[jpeg::exif_segment(&exif_with_thumbnail(&thumbnail)).expect("a segment")]);
        let nested = |depth: usize| {
            (0..depth).fold(innermost.clone(), |inner, _| {
                multi_picture(&[], &inner, b"")
            })
        };
        let record = Record::read(&nested(8)).expect("a record");
        let held = record.held(&[Class::Personal]);
        assert_eq!(held.properties, []);
        assert_eq!(held.unread, [(Part::Exif, thumbnail.len())]);
        let written = stripped_bytes(&record, &[Class::Personal]);
        assert!(!holds_bytes(&written, b"Kiel"), "a place stayed");
        assert!(
            Record::read(&written)
                .expect("read again")
                .held(&[Class::Personal])
                .is_empty()
        );
        let record = Record::read(&nested(9)).expect("a record");
        assert_eq!(
            record.held(&[Class::Personal]).unread,
            [(Part::Trailer, innermost.len())]
        );
        assert!(matches!(
            strip(&record, &[Class::Personal]),
            Err(Error::Picture(_))
        ));
    }
    /// Whether `bytes` hold `needle` anywhere.
    fn holds_bytes(bytes: &[u8], needle: &[u8]) -> bool {
        bytes.windows(needle.len()).any(|window| window == needle)
    }

    /// The bytes `record` stripped of `classes` writes.
    fn stripped_bytes(record: &Record, classes: &[Class]) -> Vec<u8> {
        strip(record, classes)
            .expect("stripped")
            .written()
            .expect("written")
            .bytes
    }

    /// An XMP segment whose `photoshop:City` is `city`.
    fn city_segment(city: &str) -> Vec<u8> {
        xmp_segment(|packet| {
            packet.set(xmp::Property::new(
                xmp::PHOTOSHOP,
                "City",
                xmp::Value::Simple(city.to_owned()),
            ));
        })
    }

    /// Verifies: REQ-METADATA-17. Technique: boundary. Oracle: specification.
    /// The first of metadatastripped's crashes (2026-12-29): an entry of a
    /// kind TIFF 6.0 does not define, whose count spelled a place, kept by
    /// a strip.
    #[test]
    fn a_strip_takes_out_an_exif_entry_of_a_kind_no_standard_defines_in_every_directory() {
        let mut exif = Exif::empty(Order::Big);
        let image = exif.directory_mut(Ifd::Image).expect("IFD0");
        image.set(Entry {
            tag: MAKE,
            kind: ASCII,
            count: 6,
            value: b"Maker\0".to_vec(),
            place: None,
        });
        // Its kind 0x224B and count "iel\x06", as the fuzzer wrote them.
        image.set(Entry {
            tag: 0x013d,
            kind: 0x224b,
            count: u32::from_be_bytes(*b"iel\x06"),
            value: vec![0; 4],
            place: None,
        });
        exif.directory_mut(Ifd::Photo)
            .expect("the Exif directory")
            .set(Entry {
                tag: EXPOSURE_TIME,
                kind: 99,
                count: 1,
                value: b"Kiel".to_vec(),
                place: None,
            });
        let block = exif.written().expect("a block").bytes;
        let file = jpeg_file(&[jpeg::exif_segment(&block).expect("a segment")]);
        assert!(holds_bytes(&file, b"Kiel"));
        let record = Record::read(&file).expect("a record");
        assert_eq!(record.held(&[]).unread, [(Part::Exif, 4), (Part::Exif, 4)]);
        let written = stripped_bytes(&record, &[]);
        assert!(!holds_bytes(&written, b"Kiel"), "a place stayed");
        let stripped = Record::read(&written).expect("read again");
        let exif = stripped.exif().expect("EXIF");
        assert!(
            exif.entries(false)
                .iter()
                .all(|(_, entry)| tiff::unit(entry.kind).is_some())
        );
        assert_eq!(exif.text(Ifd::Image, MAKE).as_deref(), Some("Maker"));
        assert!(stripped.held(&[]).is_empty());
    }

    /// Verifies: REQ-METADATA-17. Technique: partition. Oracle: specification.
    /// A maker note may hold any class -- a camera's own structure records
    /// the capture time, the serial number, the owner's name -- so it is a
    /// carrier no model reads: named, and taken out by a strip of any class,
    /// the descriptive class's capture time among them.
    #[test]
    fn a_strip_of_any_class_takes_out_the_maker_note() {
        let mut exif = Exif::empty(Order::Big);
        exif.directory_mut(Ifd::Photo)
            .expect("the Exif directory")
            .set(Entry {
                tag: tiff::MAKER_NOTE,
                kind: UNDEFINED,
                count: 19,
                value: b"2026:12:29 Kiel 042".to_vec(),
                place: None,
            });
        let block = exif.written().expect("a block").bytes;
        let record = Record::read(&jpeg_file(
            &[jpeg::exif_segment(&block).expect("a segment")],
        ))
        .expect("a record");
        assert_eq!(record.held(&[]).unread, [(Part::Exif, 19)]);
        assert_eq!(
            record.held(&[Class::Personal]).properties,
            [(Property::MakerNote, 1)]
        );
        let written = stripped_bytes(&record, &[Class::Descriptive]);
        assert!(!holds_bytes(&written, b"Kiel"), "the maker note stayed");
        let stripped = Record::read(&written).expect("read again");
        assert_eq!(stripped.exif().and_then(Exif::maker_note), None);
        assert!(stripped.held(&[Class::Personal]).is_empty());
        // A maker note in IFD0, and the Exif directory's camera owner
        // (0xA430) placed there, are no forms a model reads there: named,
        // and taken out.
        let mut exif = Exif::empty(Order::Big);
        let image = exif.directory_mut(Ifd::Image).expect("IFD0");
        image.set(Entry {
            tag: tiff::MAKER_NOTE,
            kind: UNDEFINED,
            count: 4,
            value: b"Kiel".to_vec(),
            place: None,
        });
        image.set(Entry {
            tag: 0xa430,
            kind: ASCII,
            count: 11,
            value: b"Kiel Owner\0".to_vec(),
            place: None,
        });
        let block = exif.written().expect("a block").bytes;
        let record = Record::read(&jpeg_file(
            &[jpeg::exif_segment(&block).expect("a segment")],
        ))
        .expect("a record");
        assert_eq!(record.held(&[]).unread, [(Part::Exif, 4), (Part::Exif, 11)]);
        let written = stripped_bytes(&record, &[Class::Descriptive]);
        assert!(!holds_bytes(&written, b"Kiel"), "a name stayed");
        assert!(
            Record::read(&written)
                .expect("read again")
                .held(&[])
                .is_empty()
        );
    }

    /// A directory of one value of `text`, in the tag of GPS's latitude
    /// reference.
    fn directory_of(text: &str) -> tiff::Directory {
        let mut value = text.as_bytes().to_vec();
        value.push(0);
        tiff::Directory {
            entries: vec![Entry {
                tag: LATITUDE_REFERENCE,
                kind: ASCII,
                count: u32::try_from(value.len()).expect("a count"),
                value,
                place: None,
            }],
            ..tiff::Directory::default()
        }
    }

    /// A pointer of `tag` and `kind` to `directory`.
    fn pointer_to(tag: u16, kind: u16, directory: tiff::Directory) -> tiff::Pointer {
        tiff::Pointer {
            tag,
            kind,
            directories: vec![directory],
        }
    }

    /// Verifies: REQ-METADATA-17. Technique: partition. Oracle: specification.
    /// Every form is read from the directories EXIF 3.0 (4.6.3) places: a
    /// GPS directory the Exif directory or IFD1 points to, one a private tag
    /// of kind IFD points to, a second GPS or Exif directory IFD0 points to,
    /// and an IFD2 after the thumbnail's are directories no model reads --
    /// named, and taken out with their pointers by a strip of any class;
    /// those EXIF places stay. So is a strip in IFD0 of a JPEG's EXIF, whose
    /// bytes no model reads.
    #[test]
    fn a_strip_takes_out_every_directory_exif_does_not_place() {
        let mut exif = Exif::empty(Order::Big);
        exif.set_text(Ifd::Image, MAKE, "Maker");
        exif.set_text(Ifd::Location, LATITUDE_REFERENCE, "N");
        exif.set_long(Ifd::Photo, PIXEL_WIDTH, 4_000);
        let mut structure = exif.structure().clone();
        let photo = structure.chain[0]
            .pointers
            .iter_mut()
            .find(|pointer| pointer.tag == crate::exif::EXIF_POINTER)
            .and_then(|pointer| pointer.directories.first_mut())
            .expect("the Exif directory");
        photo.pointers.push(pointer_to(
            crate::exif::GPS_POINTER,
            tiff::KIND_LONG,
            directory_of("Kiel"),
        ));
        photo.pointers.push(pointer_to(
            0xc000,
            tiff::KIND_DIRECTORY,
            directory_of("Kiel"),
        ));
        structure.chain.push(tiff::Directory {
            pointers: vec![pointer_to(
                crate::exif::GPS_POINTER,
                tiff::KIND_LONG,
                directory_of("Kiel"),
            )],
            ..tiff::Directory::default()
        });
        let mut further = directory_of("Kiel");
        further.pointers.push(pointer_to(
            crate::exif::GPS_POINTER,
            tiff::KIND_LONG,
            directory_of("Kiel"),
        ));
        structure.chain.push(further);
        for tag in [crate::exif::GPS_POINTER, crate::exif::EXIF_POINTER] {
            structure.chain[0].pointers.push(pointer_to(
                tag,
                tiff::KIND_LONG,
                directory_of("Kiel"),
            ));
        }
        structure.chain[0].pieces.push(tiff::Pieces {
            offsets: 0x0111,
            counts: 0x0117,
            ranges: std::iter::once(0..4).collect(),
        });
        let block = structure.written(b"Kiel").expect("written").bytes;
        let record = Record::read(&jpeg_file(
            &[jpeg::exif_segment(&block).expect("a segment")],
        ))
        .expect("a record");
        // IFD2's own value and the one below it count together; the strip
        // is named after the directories.
        assert_eq!(
            record.held(&[]).unread,
            [
                [(Part::Exif, 5); 5].as_slice(),
                &[(Part::Exif, 10), (Part::Exif, 4)]
            ]
            .concat()
        );
        let written = stripped_bytes(&record, &[]);
        assert!(!holds_bytes(&written, b"Kiel"), "a place stayed");
        let stripped = Record::read(&written).expect("read again");
        let exif = stripped.exif().expect("EXIF");
        assert_eq!(exif.text(Ifd::Image, MAKE).as_deref(), Some("Maker"));
        assert_eq!(
            exif.text(Ifd::Location, LATITUDE_REFERENCE).as_deref(),
            Some("N")
        );
        assert!(exif.structure().chain.len() <= 2);
        assert!(stripped.held(&[]).is_empty());
    }

    /// Verifies: REQ-METADATA-17. Technique: partition. Oracle: specification.
    /// An image's own attribute may stand in each image directory of the
    /// chain (EXIF 3.0, 4.6.4): the author in a JPEG's IFD1, or in a TIFF's
    /// next page or child image directory (`SubIFDs`, Technical Note 1), is
    /// held and stripped with IFD0's, and an edit writes it wherever it is
    /// held. A child image directory's private tags no model reads.
    #[test]
    fn an_image_s_attribute_is_held_and_stripped_in_every_directory_of_the_chain() {
        let artist = || {
            let mut directory = directory_of("Kiel Person");
            directory.entries[0].tag = ARTIST;
            directory
        };
        // Windows' author (0x9C9D) in UTF-16, beside the artist in IFD1.
        let windows: Vec<u8> = "Kiel\0".encode_utf16().flat_map(u16::to_le_bytes).collect();
        let mut thumbnail = artist();
        thumbnail.entries.push(Entry {
            tag: 0x9c9d,
            kind: 1,
            count: u32::try_from(windows.len()).expect("a count"),
            value: windows.clone(),
            place: None,
        });
        // EXIF 3.0's photographer (0xA437) in the Exif directory: a form of
        // another directory, which an edit sets where it is.
        let mut jpeg_exif = Exif::empty(Order::Big);
        jpeg_exif.set_text(Ifd::Photo, 0xa437, "Kiel Person");
        let mut jpeg_structure = jpeg_exif.structure().clone();
        jpeg_structure.chain.push(thumbnail);
        let block = jpeg_structure.written(&[]).expect("written").bytes;
        let jpeg_record =
            Record::read(&jpeg_file(
                &[jpeg::exif_segment(&block).expect("a segment")],
            ))
            .expect("a record");
        let mut private = artist();
        private.entries.push(Entry {
            tag: 0xc000,
            ..directory_of("Kiel").entries[0].clone()
        });
        let tiff_structure = tiff::Structure {
            order: Order::Little,
            chain: vec![
                tiff::Directory {
                    pointers: vec![pointer_to(0x014a, tiff::KIND_LONG, private)],
                    ..tiff::Directory::default()
                },
                artist(),
            ],
        };
        let tiff_record =
            Record::read(&tiff_structure.written(&[]).expect("written").bytes).expect("a record");
        assert_eq!(tiff_record.format(), Format::Tiff);
        assert_eq!(tiff_record.held(&[]).unread, [(Part::Directories, 5)]);
        for (record, forms) in [(jpeg_record, 3), (tiff_record, 1)] {
            assert_eq!(
                record.held(&[Class::Personal]).properties,
                [(Property::Creator, forms)]
            );
            let written = stripped_bytes(&record, &[Class::Personal]);
            assert!(!holds_bytes(&written, b"Kiel"), "a name stayed");
            assert!(
                Record::read(&written)
                    .expect("read again")
                    .held(&[Class::Personal])
                    .is_empty()
            );
            let edited = edit(
                &record,
                &[(
                    Property::Creator,
                    Some(Value::Texts(vec!["Anon".to_owned()])),
                )],
            )
            .expect("edited")
            .written()
            .expect("written")
            .bytes;
            assert!(!holds_bytes(&edited, b"Kiel Person"), "the old name stayed");
            assert!(!holds_bytes(&edited, &windows));
            // Each directory that held the author holds the new one: IFD1's
            // artist and Windows' author, a TIFF's next page and its child
            // image directory.
            let again = Record::read(&edited).expect("read again");
            let exif = again.exif().expect("EXIF");
            let mut holders: Vec<&tiff::Directory> = exif.structure().chain.iter().collect();
            holders.extend(
                exif.structure().chain[0]
                    .pointers
                    .iter()
                    .filter(|pointer| pointer.tag == 0x014a)
                    .flat_map(|pointer| &pointer.directories),
            );
            let jpeg = again.format() == Format::Jpeg;
            assert_eq!(holders.len(), if jpeg { 2 } else { 3 });
            for holder in holders {
                assert_eq!(
                    holder.entry(ARTIST).map(|entry| entry.value.as_slice()),
                    Some(b"Anon\0".as_slice())
                );
            }
            let windows_anon: Vec<u8> =
                "Anon\0".encode_utf16().flat_map(u16::to_le_bytes).collect();
            let thumbnail = exif.directory(Ifd::Thumbnail).expect("a directory");
            if jpeg {
                assert_eq!(
                    thumbnail.entry(0x9c9d).map(|entry| entry.value.clone()),
                    Some(windows_anon)
                );
            }
        }
    }

    /// A JPEG whose EXIF's GPS directory holds `place` as its latitude's
    /// reference: a raw file's preview, with the place the camera recorded.
    fn placed_jpeg(place: &str) -> Vec<u8> {
        let mut exif = Exif::empty(Order::Big);
        exif.set_text(Ifd::Location, LATITUDE_REFERENCE, place);
        let block = exif.written().expect("a block").bytes;
        jpeg_file(&[jpeg::exif_segment(&block).expect("a segment")])
    }

    /// Pieces of a directory: one piece at `range`, its offsets `offsets`
    /// and its byte counts `counts`.
    fn piece(offsets: u16, counts: u16, range: std::ops::Range<usize>) -> tiff::Pieces {
        tiff::Pieces {
            offsets,
            counts,
            ranges: std::iter::once(range).collect(),
        }
    }

    /// Verifies: REQ-METADATA-17. Technique: partition. Oracle: specification.
    /// A TIFF's JPEG of `JPEGInterchangeFormat` (TIFF 6.0, section 22) -- a
    /// raw file's preview in a child image directory -- is a picture with
    /// metadata of its own: held, and stripped as a record of its own; one
    /// that does not read goes with its directory, and IFD0's, the image,
    /// is refused by name. The Exif directory below IFD0 holds no JPEG of an
    /// image, and a directory a private tag points to none read.
    #[test]
    fn a_tiff_s_jpeg_is_held_and_stripped_as_a_record_of_its_own() {
        let preview = placed_jpeg("Kiel");
        let broken = b"\xff\xd8Kiel".to_vec();
        let file = |first: Option<&[u8]>, child: &[u8]| {
            let first = first.unwrap_or_default();
            let source = [b"pixels".as_slice(), child, first].concat();
            let child_end = 6 + child.len();
            let mut image = tiff::Directory {
                pieces: vec![piece(0x0111, 0x0117, 0..6)],
                pointers: vec![
                    pointer_to(
                        0x014a,
                        tiff::KIND_LONG,
                        tiff::Directory {
                            pieces: vec![piece(0x0201, 0x0202, 6..child_end)],
                            ..tiff::Directory::default()
                        },
                    ),
                    pointer_to(
                        crate::exif::EXIF_POINTER,
                        tiff::KIND_LONG,
                        directory_of("Exif"),
                    ),
                    pointer_to(0xc000, tiff::KIND_DIRECTORY, directory_of("Sylt")),
                ],
                ..tiff::Directory::default()
            };
            if !first.is_empty() {
                image
                    .pieces
                    .push(piece(0x0201, 0x0202, child_end..source.len()));
            }
            let structure = tiff::Structure {
                order: Order::Little,
                chain: vec![image],
            };
            structure.written(&source).expect("written").bytes
        };
        // The image's own JPEG and the preview's, each holding a place.
        let bytes = file(Some(&preview), &preview);
        let record = Record::read(&bytes).expect("a record");
        assert_eq!(record.format(), Format::Tiff);
        assert_eq!(
            record.held(&[Class::Personal]).properties,
            [(Property::Position, 2)]
        );
        assert_eq!(record.held(&[]).unread, [(Part::Directories, 5)]);
        let written = strip(&record, &[Class::Personal])
            .expect("stripped")
            .written()
            .expect("written");
        assert!(
            !holds_bytes(&written.bytes, b"Kiel"),
            "the preview's place stayed"
        );
        assert_eq!(
            written.inverse.applied(&written.bytes).as_deref(),
            Ok(bytes.as_slice())
        );
        let stripped = Record::read(&written.bytes).expect("read again");
        assert!(stripped.held(&[Class::Personal]).is_empty());
        let image = &stripped.exif().expect("a structure").structure().chain[0];
        let child = image.pointed(0x014a).expect("the preview's directory");
        assert_eq!(child.pieces.len(), 1);
        assert_eq!(image.pieces.len(), 2);
        // One that does not read goes with its directory.
        let record = Record::read(&file(None, &broken)).expect("a record");
        assert_eq!(
            record.held(&[]).unread,
            [(Part::Directories, 5), (Part::Directories, 6)]
        );
        let written = stripped_bytes(&record, &[]);
        assert!(!holds_bytes(&written, b"Kiel"), "the JPEG stayed");
        let stripped = Record::read(&written).expect("read again");
        let image = &stripped.exif().expect("a structure").structure().chain[0];
        let tags: Vec<u16> = image.pointers.iter().map(|pointer| pointer.tag).collect();
        assert_eq!(tags, [crate::exif::EXIF_POINTER]);
        assert!(stripped.held(&[]).is_empty());
        // IFD0's is the image, which cannot go.
        let record = Record::read(&file(Some(&broken), &preview)).expect("a record");
        assert!(matches!(strip(&record, &[]), Err(Error::Embedded(0x0201))));
    }

    /// Verifies: REQ-METADATA-17. Technique: partition. Oracle: specification.
    /// A TIFF's strip or tile that is a JPEG (TIFF Technical Note 2)
    /// holding metadata -- a raw file's preview, its EXIF with the place --
    /// is a piece no model reads: named, and left out with its page; IFD0's,
    /// the image, is refused by name. A JPEG strip of its frame and scans
    /// alone is content.
    #[test]
    fn a_tiff_s_jpeg_strip_holding_metadata_goes_with_its_page() {
        let preview = placed_jpeg("Kiel");
        let plain = jpeg_file(&[]);
        let file = |first: &[u8], page: &[u8]| {
            let source = [first, page].concat();
            let structure = tiff::Structure {
                order: Order::Little,
                chain: vec![
                    tiff::Directory {
                        pieces: vec![piece(0x0111, 0x0117, 0..first.len())],
                        ..tiff::Directory::default()
                    },
                    tiff::Directory {
                        pieces: vec![piece(0x0111, 0x0117, first.len()..source.len())],
                        ..tiff::Directory::default()
                    },
                ],
            };
            let bytes = structure.written(&source).expect("written").bytes;
            Record::read(&bytes).expect("a record")
        };
        let pages = |record: &Record| record.exif().expect("a structure").structure().chain.len();
        let record = file(&plain, &preview);
        assert_eq!(
            record.held(&[]).unread,
            [(Part::Directories, preview.len())]
        );
        let written = stripped_bytes(&record, &[]);
        assert!(!holds_bytes(&written, b"Kiel"), "the preview stayed");
        let stripped = Record::read(&written).expect("read again");
        assert_eq!(pages(&stripped), 1);
        assert!(stripped.held(&[]).is_empty());
        let content = file(&plain, &plain);
        assert!(content.held(&[]).is_empty());
        let kept = Record::read(&stripped_bytes(&content, &[])).expect("read again");
        assert_eq!(pages(&kept), 2);
        let record = file(&preview, &plain);
        assert!(matches!(strip(&record, &[]), Err(Error::Embedded(0x0111))));
    }

    /// Verifies: REQ-METADATA-17. Technique: partition. Oracle: specification.
    /// An uncompressed thumbnail's strips in IFD1 (EXIF 3.0, 4.6.4) may hold
    /// anything: named, and left out with IFD1 itself, whose compression
    /// and dimensions would otherwise describe a thumbnail no longer there.
    #[test]
    fn an_uncompressed_thumbnail_goes_with_its_directory() {
        let mut exif = Exif::empty(Order::Big);
        exif.set_text(Ifd::Image, MAKE, "Maker");
        let mut structure = exif.structure().clone();
        structure.chain.push(tiff::Directory {
            entries: vec![Entry {
                tag: 0x0103,
                kind: 3,
                count: 1,
                value: vec![0, 1],
                place: None,
            }],
            pieces: vec![piece(0x0111, 0x0117, 0..4)],
            ..tiff::Directory::default()
        });
        let block = structure.written(b"Kiel").expect("written").bytes;
        let record = Record::read(&jpeg_file(
            &[jpeg::exif_segment(&block).expect("a segment")],
        ))
        .expect("a record");
        assert_eq!(record.held(&[]).unread, [(Part::Exif, 4)]);
        let written = stripped_bytes(&record, &[]);
        assert!(!holds_bytes(&written, b"Kiel"), "the thumbnail stayed");
        let stripped = Record::read(&written).expect("read again");
        let exif = stripped.exif().expect("EXIF");
        assert_eq!(exif.directory(Ifd::Thumbnail), None);
        assert_eq!(exif.text(Ifd::Image, MAKE).as_deref(), Some("Maker"));
        assert!(stripped.held(&[]).is_empty());
    }

    /// Verifies: REQ-METADATA-17. Technique: partition. Oracle: specification.
    /// A C2PA manifest (a JPEG's `APP11` of JUMBF) may hold EXIF's place in
    /// an assertion, and a strip breaks its binding: named, and left out by
    /// a strip of any class (decision 0315 point 1).
    #[test]
    fn a_strip_of_any_class_leaves_the_c2pa_manifest_out() {
        let manifest = b"JP\0\x01Kiel in an assertion";
        let mut segment = vec![0xff, 0xeb, 0, 0];
        segment.extend_from_slice(manifest);
        let length = u16::try_from(manifest.len() + 2).expect("a length");
        segment[2..4].copy_from_slice(&length.to_be_bytes());
        let record =
            Record::read(&jpeg_file(&[segment, city_segment("Hamburg")])).expect("a record");
        assert_eq!(
            record.held(&[]).unread,
            [(Part::Provenance, manifest.len() + 4)]
        );
        let written = stripped_bytes(&record, &[Class::Technical]);
        assert!(!holds_bytes(&written, b"Kiel"), "the manifest stayed");
        let stripped = Record::read(&written).expect("read again");
        assert_eq!(stripped.layout().all(Part::Provenance).count(), 0);
        assert_eq!(stripped.value(Property::City), Some(text("Hamburg")));
    }

    /// Verifies: REQ-METADATA-16, REQ-METADATA-17. Technique: boundary. Oracle: specification.
    /// The second of metadatastripped's crashes (2026-12-29): a control
    /// character IIM held, which XML 1.0 does not (production 2), written
    /// into XMP by MWG's reconciling as a packet that did not read.
    #[test]
    fn a_control_character_iim_holds_reads_as_a_replacement_that_xmp_holds() {
        // No digest: IIM is read before XMP, and written into it.
        let section = resources::Section {
            blocks: vec![resources::Block {
                signature: resources::PHOTOSHOP,
                id: resources::IPTC,
                name: Vec::new(),
                data: iim(&[(iptc::CITY, "K\u{8}el")]).written(),
            }],
            padding: 0,
        };
        let file = jpeg_file(&[city_segment("Kiel"), resources_segment(&section)]);
        let record = Record::read(&file).expect("a record");
        assert_eq!(record.value(Property::City), Some(text("K\u{fffd}el")));
        for changed in [
            strip(&record, &[Class::Technical]),
            edit(&record, &[(Property::Title, Some(text("Harbour")))]),
        ] {
            let written = changed.expect("changed").written().expect("written");
            let again = Record::read(&written.bytes).expect("read again");
            assert!(again.unreadable().is_empty(), "{:?}", again.unreadable());
            assert_eq!(
                again
                    .xmp()
                    .and_then(|packet| packet.text(xmp::PHOTOSHOP, "City")),
                Some("K\u{fffd}el")
            );
            assert_eq!(again.value(Property::City), Some(text("K\u{fffd}el")));
        }
        // A person's text holding one is refused, as no XMP could hold it.
        assert!(matches!(
            edit(&record, &[(Property::City, Some(text("K\u{8}el")))]),
            Err(Error::Character("city"))
        ));
        assert!(matches!(
            edit(
                &record,
                &[(
                    Property::Keywords,
                    Some(Value::Texts(vec!["harbour".to_owned(), "\0".to_owned()]))
                )]
            ),
            Err(Error::Character("keywords"))
        ));
        // A tab, a line feed and a carriage return XML holds.
        assert!(
            edit(
                &record,
                &[(Property::Description, Some(text("a\tb\nc\rd")))]
            )
            .is_ok()
        );
    }

    /// Verifies: REQ-METADATA-17. Technique: partition. Oracle: specification.
    /// Photoshop's resources no model reads go -- a URL
    /// (1035), the second copy of the EXIF (1059), a digest of no IIM --
    /// those that show the content stay, and no resource keeps its name,
    /// which is named among the carriers no model reads until then.
    #[test]
    fn a_strip_keeps_only_the_resources_that_show_the_content_without_their_names() {
        let mut section = resolution();
        section.blocks[0].name = b"Kiel".to_vec();
        for (id, data) in [
            (0x040b, b"https://kiel.example/".to_vec()),
            (0x0423, b"a copy of the EXIF".to_vec()),
            (resources::IPTC_DIGEST, b"Kiel, sixteen by".to_vec()),
        ] {
            section.blocks.push(resources::Block {
                signature: resources::PHOTOSHOP,
                id,
                name: Vec::new(),
                data,
            });
        }
        let record = Record::read(&jpeg_file(&[resources_segment(&section)])).expect("a record");
        assert_eq!(
            record.held(&[]).unread,
            [
                (Part::Resources, 4),
                (Part::Resources, 21),
                (Part::Resources, 18),
                (Part::Resources, 16)
            ]
        );
        let written = stripped_bytes(&record, &[Class::Proof]);
        assert!(!holds_bytes(&written, b"Kiel"), "a place stayed");
        let stripped = Record::read(&written).expect("read again");
        let blocks = &stripped.resources().expect("resources").blocks;
        assert_eq!(blocks.len(), 1);
        assert_eq!(
            (blocks[0].id, blocks[0].name.as_slice(), &blocks[0].data),
            (0x03ed, &[][..], &resolution().blocks[0].data)
        );
        assert!(stripped.held(&[]).is_empty());
    }

    /// A big-endian EXIF block whose IFD1 holds `thumbnail` as its JPEG,
    /// laid by hand: IFD0 at 8 (an upright orientation), IFD1 at 26, the
    /// thumbnail at 56.
    fn exif_with_thumbnail(thumbnail: &[u8]) -> Vec<u8> {
        let length = u32::try_from(thumbnail.len()).expect("a length");
        let mut block = b"MM\0*\0\0\0\x08".to_vec();
        block.extend_from_slice(&[0, 1, 0x01, 0x12, 0, 3, 0, 0, 0, 1, 0, 1, 0, 0, 0, 0, 0, 26]);
        block.extend_from_slice(&[0, 2, 0x02, 0x01, 0, 4, 0, 0, 0, 1, 0, 0, 0, 56]);
        block.extend_from_slice(&[0x02, 0x02, 0, 4, 0, 0, 0, 1]);
        block.extend_from_slice(&length.to_be_bytes());
        block.extend_from_slice(&[0, 0, 0, 0]);
        block.extend_from_slice(thumbnail);
        block
    }

    /// Photoshop's resources holding a thumbnail resource (1036) of
    /// `image`: its header of a JPEG of one pixel, then the image.
    fn thumbnail_resource(image: &[u8]) -> resources::Section {
        let length = u32::try_from(image.len()).expect("a length");
        let mut data = vec![0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 4, 0, 0, 0, 4];
        data.extend_from_slice(&length.to_be_bytes());
        data.extend_from_slice(&[0, 24, 0, 1]);
        data.extend_from_slice(image);
        resources::Section {
            blocks: vec![resources::Block {
                signature: resources::PHOTOSHOP,
                id: 0x040c,
                name: Vec::new(),
                data,
            }],
            padding: 0,
        }
    }

    /// An XMP segment whose `xmp:Thumbnails` holds `image` as its one
    /// thumbnail's, as it is.
    fn thumbnail_packet(image: &str) -> Vec<u8> {
        xmp_segment(|packet| {
            let thumbnail = xmp::Value::Structure(vec![
                xmp::Property::new(
                    xmp::XMP_GRAPHICS_IMAGE,
                    "format",
                    xmp::Value::Simple("JPEG".to_owned()),
                ),
                xmp::Property::new(
                    xmp::XMP_GRAPHICS_IMAGE,
                    "image",
                    xmp::Value::Simple(image.to_owned()),
                ),
            ]);
            packet.set(xmp::Property::new(
                xmp::XMP,
                "Thumbnails",
                xmp::Value::Array(xmp::Array {
                    kind: xmp::ArrayKind::Alt,
                    items: vec![xmp::Item {
                        value: thumbnail,
                        language: None,
                        qualifiers: Vec::new(),
                    }],
                }),
            ));
        })
    }

    /// Verifies: REQ-METADATA-17. Technique: partition. Oracle: specification.
    /// A thumbnail in EXIF, in Photoshop's resources and in
    /// XMP that holds a place of its own: counted where the file is, and
    /// stripped as a record of its own by a strip that keeps it.
    #[test]
    fn a_strip_strips_each_thumbnail_it_keeps_as_a_record_of_its_own() {
        let thumbnail = jpeg_file(&[frame(), city_segment("Kiel")]);
        let encoded = atomos_cryptography::base64::encode(&thumbnail);
        // RFC 2045's line breaks, which a reader passes over.
        let broken = format!("{}\n{}", &encoded[..40], &encoded[40..]);
        let files = [
            jpeg_file(&[jpeg::exif_segment(&exif_with_thumbnail(&thumbnail)).expect("a segment")]),
            jpeg_file(&[resources_segment(&thumbnail_resource(&thumbnail))]),
            jpeg_file(&[thumbnail_packet(&broken)]),
        ];
        for file in files {
            let record = Record::read(&file).expect("a record");
            assert_eq!(record.thumbnails().len(), 1);
            assert_eq!(
                record.held(&[Class::Personal]).properties,
                [(Property::City, 1)]
            );
            let stripped =
                Record::read(&stripped_bytes(&record, &[Class::Personal])).expect("read again");
            let thumbnails = stripped.thumbnails();
            assert_eq!(thumbnails.len(), 1, "the thumbnail stays");
            let (_, kept) = &thumbnails[0];
            assert!(!holds_bytes(kept, b"Kiel"), "a place stayed");
            assert!(Record::read(kept).is_ok());
            assert!(stripped.held(&[Class::Personal]).is_empty());
        }
        // A thumbnail resource's header whose fields hold bytes of their own
        // -- a place where the bytes of a row belong -- is named, and
        // written anew from the JPEG's frame.
        let mut section = thumbnail_resource(&thumbnail);
        section.blocks[0].data[12..16].copy_from_slice(b"Sylt");
        let record = Record::read(&jpeg_file(&[resources_segment(&section)])).expect("a record");
        assert_eq!(record.held(&[]).unread, [(Part::Resources, 28)]);
        let written = stripped_bytes(&record, &[]);
        assert!(!holds_bytes(&written, b"Sylt"), "a place stayed");
        let stripped = Record::read(&written).expect("read again");
        let data = &stripped.resources().expect("resources").blocks[0].data;
        assert_eq!(data[..16], [0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 4]);
        assert!(stripped.held(&[]).is_empty());
        // An EXIF thumbnail its strip grows -- an IIM's digest added -- goes,
        // as it could carry the block past its segment.
        let grown = jpeg_file(&[
            frame(),
            resources_segment(&resources::Section {
                blocks: vec![resources::Block {
                    signature: resources::PHOTOSHOP,
                    id: resources::IPTC,
                    name: Vec::new(),
                    data: iim(&[(iptc::OBJECT_NAME, "Harbour")]).written(),
                }],
                padding: 0,
            }),
        ]);
        let record = Record::read(&jpeg_file(&[jpeg::exif_segment(&exif_with_thumbnail(
            &grown,
        ))
        .expect("a segment")]))
        .expect("a record");
        assert_eq!(record.thumbnails().len(), 1);
        let stripped =
            Record::read(&stripped_bytes(&record, &[Class::Personal])).expect("read again");
        assert_eq!(stripped.thumbnails(), []);
        assert_eq!(
            stripped
                .exif()
                .and_then(|exif| exif.directory(Ifd::Thumbnail)),
            None
        );
    }

    /// Verifies: REQ-METADATA-17, REQ-METADATA-19. Technique: partition. Oracle: specification.
    /// A thumbnail that does not read is a block
    /// that does not read: named, and left out by a strip with what holds
    /// it -- IFD1, the resource, the structure and its property.
    #[test]
    fn a_thumbnail_that_does_not_read_is_named_and_left_out_by_a_strip() {
        let files = [
            (
                jpeg_file(&[
                    jpeg::exif_segment(&exif_with_thumbnail(b"Kiel, no picture"))
                        .expect("a segment"),
                ]),
                Part::Exif,
            ),
            (
                jpeg_file(&[resources_segment(&thumbnail_resource(b"Kiel, no picture"))]),
                Part::Resources,
            ),
            (
                jpeg_file(&[thumbnail_packet("Kiel, no picture")]),
                Part::Xmp,
            ),
        ];
        for (file, part) in files {
            let record = Record::read(&file).expect("a record");
            // A resource's header with no frame to make it by is named too.
            let header = if part == Part::Resources {
                vec![(part, 28)]
            } else {
                Vec::new()
            };
            assert_eq!(record.held(&[]).unread, [header, vec![(part, 16)]].concat());
            let written = stripped_bytes(&record, &[]);
            assert!(!holds_bytes(&written, b"Kiel"), "a place stayed");
            let stripped = Record::read(&written).expect("read again");
            assert_eq!(stripped.thumbnails(), []);
            assert!(stripped.held(&[]).is_empty());
        }
        // A thumbnail resource of raw pixels (format 0) holds nothing but
        // the picture -- one pixel, its row padded to four bytes -- where its
        // header is the one its size makes: kept as it is.
        let mut raw = thumbnail_resource(&[0x10, 0x20, 0x30, 0]);
        raw.blocks[0].data[3] = 0;
        let record = Record::read(&jpeg_file(&[resources_segment(&raw)])).expect("a record");
        assert_eq!(record.thumbnails(), []);
        assert!(record.held(&[]).is_empty());
        let stripped = Record::read(&stripped_bytes(&record, &[])).expect("read again");
        assert_eq!(
            stripped.resources().map(|section| &section.blocks),
            Some(&raw.blocks)
        );
        // One of more bytes than its header says is named, and goes.
        let mut longer = thumbnail_resource(b"Kiel, pixels");
        longer.blocks[0].data[3] = 0;
        let record = Record::read(&jpeg_file(&[resources_segment(&longer)])).expect("a record");
        assert_eq!(record.held(&[]).unread, [(Part::Resources, 40)]);
        let written = stripped_bytes(&record, &[]);
        assert!(!holds_bytes(&written, b"Kiel"), "a place stayed");
        assert!(
            Record::read(&written)
                .expect("read again")
                .held(&[])
                .is_empty()
        );
        // A strip of the derived class takes the thumbnail out before it is
        // read at all.
        let record = Record::read(&jpeg_file(&[jpeg::exif_segment(&exif_with_thumbnail(
            &jpeg_file(&[city_segment("Kiel")]),
        ))
        .expect("a segment")]))
        .expect("a record");
        assert!(!holds_bytes(
            &stripped_bytes(&record, &[Class::Derived]),
            b"Kiel"
        ));
    }
}
