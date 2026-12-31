// SPDX-License-Identifier: Apache-2.0

//! The three operations, the only way to change a file's metadata
//! (decision 0315 point 2). Each takes a record and gives a new one, the
//! one taken left as it was:
//!
//! - [`edit`]: a person changes properties; every form of each present
//!   changes with it, as MWG 2.0 (4.3) has a changer do, and nothing else;
//! - [`transform`]: an app changed the content; what the change made
//!   untrue is corrected by the table of EXIF 3.0 annex H and XMP Part 1
//!   section 8.6, the rest kept;
//! - [`strip`]: a person leaves out classes; every form of every property
//!   of them goes, and no byte of them stays in the file written.

use crate::container::{Format, Part, Role, jpeg};
use crate::exif::{Exif, Ifd, KIND_RATIONAL, KIND_SIGNED_RATIONAL};
use crate::iptc::resources;
use crate::record::{
    Appended, Error, Model, PHOTOSHOP_COPIES, Record, is_text_form, is_unread_tag,
};
use crate::semantic::{Class, Form, Property, Value};
use crate::tiff::{self, Directory, Entry, Order};
use crate::xmp;

/// A change of a file's content, which [`transform`] corrects the
/// metadata for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Change {
    /// Scaled to another size.
    Resized,
    /// Turned or flipped, its pixels laid as they are shown: its
    /// orientation upright.
    Turned,
    /// Cut to a part of it.
    Cropped,
    /// Converted to another colour space.
    Converted,
    /// Encoded again, its pixels unchanged.
    Encoded,
    /// Written as a new file, not over the one read.
    Copied,
}

impl Change {
    /// Whether it changes the pixels, so that a copy of them -- a
    /// thumbnail, a preview -- and another program's instructions for
    /// them are no longer true.
    fn changes_pixels(self) -> bool {
        matches!(
            self,
            Self::Resized | Self::Turned | Self::Cropped | Self::Converted
        )
    }

    /// Whether it moves the pixels, so that a region named on them -- a
    /// face -- is no longer where it was.
    fn moves_pixels(self) -> bool {
        matches!(self, Self::Turned | Self::Cropped)
    }
}

/// The content a transform's metadata is written into: the file an
/// encoder wrote, which holds the content alone, and its size in pixels.
#[derive(Debug, Clone, Copy)]
pub struct Content<'a> {
    /// The encoded file.
    pub bytes: &'a [u8],
    /// Its width in pixels.
    pub width: u32,
    /// Its height in pixels.
    pub height: u32,
}

/// Whether `property` says how the content is shown -- its orientation,
/// its colour space -- so that a strip keeps it: leaving it out would
/// change the picture, not its metadata.
fn shows_the_content(property: Property) -> bool {
    matches!(property, Property::Orientation | Property::ColourSpace)
}

/// `record` with `changes` made: each property given a value written into
/// every form of it present (or, where none is, into XMP and, for what
/// EXIF defines, EXIF), each given none taken out of every form.
///
/// # Errors
///
/// [`Error::Fixed`] for a property a person does not edit
/// ([`Property::is_editable`]), [`Error::Shape`] for a value of another
/// shape than its property's or an orientation outside EXIF's 1 to 8,
/// [`Error::Iptc`] for an IIM digest the cryptography library refuses.
/// The record is then as it was.
pub fn edit(record: &Record, changes: &[(Property, Option<Value>)]) -> Result<Record, Error> {
    for (property, value) in changes {
        if !property.is_editable() {
            return Err(Error::Fixed(property.word()));
        }
        let fits = value.as_ref().is_none_or(|value| {
            value.fits(property.shape())
                && (*property != Property::Orientation || matches!(value, Value::Number(1..=8)))
        });
        if !fits {
            return Err(Error::Shape(property.word()));
        }
    }
    let mut edited = record.clone();
    for (property, value) in changes {
        match value {
            Some(value) => edited.set(*property, value)?,
            None => {
                for form in property.forms() {
                    edited.remove_form(*form);
                }
            }
        }
    }
    edited.settle()?;
    Ok(edited)
}

/// `record` with every form of every property of `classes` taken out, and
/// with them what [`Property::companions`] names; what shows the content
/// -- the orientation and the colour space -- stays. The blocks that do
/// not read go too, and every carrier no model reads, since what it holds
/// cannot be told and may be of any class: the application segments and
/// ancillary chunks, a PNG's texts of other keywords, Photoshop's copies of
/// EXIF and XMP, an image directory's private tags. Each further image a
/// JPEG's Multi-Picture index names is stripped as a record of its own.
/// What the record written holds of them is nothing: every block is
/// written anew from its model, padded with zeros. The media after the
/// picture that are no image -- a Motion Photo's video -- stay, named by
/// [`Record::held`].
///
/// # Errors
///
/// [`Error::Picture`] for a further image that does not read or that
/// indexes further images of its own,
/// [`Error::Overlaid`] for a TIFF's piece that lies over its metadata,
/// [`Error::Iptc`] for an IIM digest the cryptography library refuses.
pub fn strip(record: &Record, classes: &[Class]) -> Result<Record, Error> {
    let mut stripped = record.clone();
    if let Some(tag) = stripped.exif.as_ref().and_then(Exif::overlaid) {
        return Err(Error::Overlaid(tag));
    }
    for property in Property::ALL {
        if classes.contains(&property.class()) && !shows_the_content(property) {
            for form in property.forms().iter().chain(property.companions()) {
                stripped.remove_form(*form);
            }
        }
    }
    strip_pictures(&mut stripped, classes)?;
    // A PNG's text under a keyword no property is written in, Photoshop's
    // copies of EXIF and XMP and an image directory's private tags: no
    // model reads them, so what they hold cannot be told.
    for text in &mut stripped.texts {
        if text.text.is_some() && !is_text_form(&text.keyword) {
            text.text = None;
            text.changed = true;
        }
    }
    if let Some(section) = stripped.resources.as_mut()
        && section
            .blocks
            .iter()
            .any(|block| PHOTOSHOP_COPIES.contains(&block.id))
    {
        section
            .blocks
            .retain(|block| !PHOTOSHOP_COPIES.contains(&block.id));
        stripped.changed.insert(Model::Resources);
    }
    if let Some(exif) = stripped.exif.as_mut() {
        exif.remove_entries(is_unread_tag);
    }
    stripped.unreadable_left_out = true;
    // So are the segments and chunks no model reads: what they hold cannot
    // be told either (a camera's own segment may hold the place).
    stripped
        .left_out
        .extend([Part::Application, Part::Ancillary]);
    // Every model is written anew, so that no byte its block held beyond
    // its values -- a value no entry names any more, padding -- stays.
    for (held, model) in [
        (stripped.exif.is_some(), Model::Exif),
        (stripped.xmp.is_some(), Model::Xmp),
        (stripped.iim.is_some(), Model::Iim),
    ] {
        if held {
            stripped.changed.insert(model);
        }
    }
    // An IIM in Photoshop's resources that does not read is such a block:
    // it goes, and the resources around it stay.
    if stripped.iim.is_none()
        && let Some(section) = stripped.resources.as_mut()
        && section.iim().is_some()
    {
        section
            .blocks
            .retain(|block| !matches!(block.id, resources::IPTC | resources::IPTC_DIGEST));
        stripped.changed.insert(Model::Resources);
    }
    stripped.settle()?;
    Ok(stripped)
}

/// `stripped`'s further images, those a JPEG's Multi-Picture index names
/// after the picture, each stripped of `classes` as a record of its own; the
/// bytes between them -- a video, padding -- kept as they are.
fn strip_pictures(stripped: &mut Record, classes: &[Class]) -> Result<(), Error> {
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
        if place.start < at || place.end > trailer.end {
            return Err(Error::Picture(place.start));
        }
        written.extend_from_slice(&stripped.source[at..place.start]);
        let image = Record::read(&stripped.source[place.clone()])
            .map_err(|_| Error::Picture(place.start))?;
        // CIPA DC-007 indexes the further images in the first alone: a
        // further image that names images of its own is refused, so that
        // a file nests no strip within a strip, however deep it is built.
        if image
            .further_pictures()
            .is_some_and(|nested| !nested.is_empty())
        {
            return Err(Error::Picture(place.start));
        }
        let bytes = strip(&image, classes)?.written()?.bytes;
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

/// The record of `content`, an encoder's file of the content `record`'s
/// file held after `changes`, with `record`'s metadata corrected by the
/// table of EXIF 3.0 annex H and XMP Part 1 section 8.6 (decision 0315
/// point 1):
///
/// | Change | Corrected |
/// |---|---|
/// | any | `xmpMM:InstanceID` new, where the file has XMP; the dimensions in every form present |
/// | resized, turned, cropped, converted | thumbnails, previews and further images left out; `crs:` left out |
/// | turned, cropped | regions on the picture (MWG's, Microsoft's) left out |
/// | turned | the orientation upright in every form present |
/// | converted | EXIF's and XMP's colour space left out: the encoder's profile says it |
/// | copied | `xmpMM:DocumentID` new, `xmpMM:DerivedFrom` naming the original |
///
/// What no row names is kept: the models whole, and from a file of the
/// same format the segments or chunks no model reads -- application
/// segments, comments, text, an ICC profile where the content's file has
/// none and the colours were not converted, the blocks that do not read.
/// A proof of origin is never carried: the change broke it (see
/// [`Record::held`] with [`Class::Proof`] to name it before).
///
/// # Errors
///
/// [`Error::Container`] for `content` that is no JPEG, PNG or TIFF,
/// [`Error::Random`] where the machine gives no random bytes for an
/// identifier, and the errors of [`Record::written`].
pub fn transform(
    record: &Record,
    changes: &[Change],
    content: Content<'_>,
) -> Result<Record, Error> {
    let mut corrected = record.clone();
    if changes.iter().any(|change| change.changes_pixels()) {
        for property in [Property::Thumbnails, Property::DevelopSettings] {
            for form in property.forms() {
                corrected.remove_form(*form);
            }
        }
        // The media after the picture are of the pixels before: a gain map,
        // the other half of a pair, a video. They go, and with them what
        // points at them.
        for form in Property::AppendedMedia
            .forms()
            .iter()
            .chain(Property::AppendedMedia.companions())
        {
            corrected.remove_form(*form);
        }
        corrected.left_out.insert(Part::Trailer);
    }
    if changes.iter().any(|change| change.moves_pixels()) {
        corrected.remove_form(Form::Xmp(xmp::MWG_REGIONS, "Regions"));
        corrected.remove_form(Form::Xmp(crate::semantic::MICROSOFT_PHOTO, "RegionInfo"));
    }
    // The subject's place is in pixels (EXIF 3.0, SubjectArea and
    // SubjectLocation): a change of size or of where the pixels lie makes
    // it untrue.
    if changes
        .iter()
        .any(|change| change.moves_pixels() || *change == Change::Resized)
    {
        for form in SUBJECT_PLACES {
            corrected.remove_form(form);
        }
    }
    if changes.contains(&Change::Turned) && corrected.value(Property::Orientation).is_some() {
        corrected.set(Property::Orientation, &Value::Number(1))?;
    }
    if changes.contains(&Change::Converted) {
        for form in Property::ColourSpace.forms() {
            if !matches!(form, Form::Part(_)) {
                corrected.remove_form(*form);
            }
        }
    }
    for (property, size) in [
        (Property::Width, content.width),
        (Property::Height, content.height),
    ] {
        if corrected.value(property).is_some() {
            corrected.set(property, &Value::Number(size))?;
        }
    }
    if let Some(packet) = corrected.xmp.as_mut() {
        identify(packet, changes.contains(&Change::Copied))?;
    }
    let mut target = Record::read(content.bytes)?;
    if target.format == Format::Png && corrected.iim.is_some() {
        // A PNG holds no IIM: what is read from it goes into XMP first, so
        // that no value read is lost with it (MWG 2.0, 4.3).
        corrected.reconcile_into_xmp()?;
    }
    carry(
        &corrected,
        &mut target,
        changes.contains(&Change::Converted),
    );
    target.settle()?;
    let written = target.written()?;
    let mut made = Record::read(&written.bytes)?;
    made.not_carried = Property::ALL
        .iter()
        .flat_map(|property| property.forms().iter().chain(property.companions()))
        .filter(|form| record.holds(**form) && !made.holds(**form))
        .copied()
        .collect();
    Ok(made)
}

/// The forms of the subject's place in pixels: EXIF's `SubjectArea` and
/// `SubjectLocation`, and XMP's.
const SUBJECT_PLACES: [Form; 4] = [
    Form::Exif(Ifd::Photo, 0x9214),
    Form::Exif(Ifd::Photo, 0xa214),
    Form::Xmp(xmp::EXIF, "SubjectArea"),
    Form::Xmp(xmp::EXIF, "SubjectLocation"),
];

/// What begins an application segment that is a copy of the content -- a
/// JFIF or JFXX thumbnail, `FlashPix`'s previews -- or that the encoder
/// writes itself: a transform never carries one over.
const ENCODERS_SEGMENTS: [&[u8]; 3] = [b"JFIF\0", b"JFXX\0", b"FPXR\0"];

/// A new identifier of XMP Media Management: a random UUID (RFC 9562
/// version 4) after `prefix`.
fn identifier(prefix: &str) -> Result<String, Error> {
    let mut bytes = atomos_cryptography::random::public_array::<16>().map_err(Error::Random)?;
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let hex = atomos_hexadecimal::encode(bytes);
    Ok(format!(
        "{prefix}{}-{}-{}-{}-{}",
        &hex[..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..]
    ))
}

/// `packet` given a new `xmpMM:InstanceID`, and where it is `copied`, a
/// new `xmpMM:DocumentID` with `xmpMM:DerivedFrom` naming the instance and
/// document it was made from (XMP Part 1, 8.6).
fn identify(packet: &mut xmp::Packet, copied: bool) -> Result<(), Error> {
    let instance = identifier("xmp.iid:")?;
    let document = identifier("xmp.did:")?;
    let simple = |local: &str, text: String| {
        xmp::Property::new(xmp::XMP_MM, local, xmp::Value::Simple(text))
    };
    if copied {
        let reference = |local: &str| {
            packet.text(xmp::XMP_MM, local).map(|text| {
                xmp::Property::new(
                    STREF,
                    local_of_reference(local),
                    xmp::Value::Simple(text.to_owned()),
                )
            })
        };
        let fields: Vec<xmp::Property> = ["InstanceID", "DocumentID"]
            .iter()
            .filter_map(|local| reference(local))
            .collect();
        let original = if packet.text(xmp::XMP_MM, "OriginalDocumentID").is_none() {
            packet.text(xmp::XMP_MM, "DocumentID").map(str::to_owned)
        } else {
            None
        };
        if !fields.is_empty() {
            packet.set(xmp::Property::new(
                xmp::XMP_MM,
                "DerivedFrom",
                xmp::Value::Structure(fields),
            ));
        }
        if let Some(original) = original {
            packet.set(simple("OriginalDocumentID", original));
        }
        packet.set(simple("DocumentID", document));
    }
    packet.set(simple("InstanceID", instance));
    Ok(())
}

/// The namespace of XMP's resource references, `stRef` (XMP Part 1,
/// 8.2.2.9).
const STREF: &str = "http://ns.adobe.com/xap/1.0/sType/ResourceRef#";

/// The `stRef` field naming what the `xmpMM` property `local` names.
fn local_of_reference(local: &str) -> &'static str {
    if local == "InstanceID" {
        "instanceID"
    } else {
        "documentID"
    }
}

/// `corrected`'s models carried into `target`, and from a file of the same
/// format the regions no model reads.
fn carry(corrected: &Record, target: &mut Record, converted: bool) {
    if target.format == Format::Tiff {
        carry_into_tiff(corrected, target);
    } else {
        if let Some(exif) = &corrected.exif {
            // A TIFF's structure is its content's too: only what is
            // metadata of it is carried into another format.
            target.exif = Some(if corrected.format == Format::Tiff {
                let mut fresh = Exif::empty(exif.order());
                carry_exif(exif, &mut fresh);
                fresh
            } else {
                exif.clone()
            });
            target.changed.insert(Model::Exif);
        }
        if corrected.format == Format::Jpeg && target.format == Format::Jpeg {
            target.resources.clone_from(&corrected.resources);
            target.iim.clone_from(&corrected.iim);
            if target.resources.is_some() {
                target.changed.insert(Model::Resources);
            }
        }
    }
    if let Some(packet) = &corrected.xmp {
        target.xmp = Some(packet.clone());
        target.changed.insert(Model::Xmp);
    }
    if corrected.format != target.format || target.format == Format::Tiff {
        return;
    }
    carry_appended(corrected, target);
    let target_has_profile = target.layout.all(Part::Icc).next().is_some();
    for (index, region) in corrected.layout.regions.iter().enumerate() {
        let unreadable = corrected.unreadable_regions.contains(&index);
        let carried = match region.part {
            Part::Application => !ENCODERS_SEGMENTS
                .iter()
                .any(|start| jpeg::payload(&corrected.source, region).starts_with(start)),
            Part::Ancillary | Part::Comment | Part::Text => true,
            Part::Icc => !converted && !target_has_profile,
            part => unreadable && part.role() == Role::Block,
        };
        if carried && !corrected.left_out.contains(&region.part) {
            target
                .carried
                .push(corrected.source[region.range.clone()].to_vec());
        }
    }
}

/// `corrected`'s media after the picture carried after `target`'s, of the
/// same format, where the pixels stayed and the content's file has none of
/// its own: the bytes as they are, and a JPEG's Multi-Picture index with
/// them, written anew for where its images then lie.
fn carry_appended(corrected: &Record, target: &mut Record) {
    if corrected.left_out.contains(&Part::Trailer)
        || target.layout.all(Part::Trailer).next().is_some()
        || target.layout.all(Part::MultiPicture).next().is_some()
    {
        return;
    }
    let appended = if let Some(appended) = &corrected.appended {
        appended.clone()
    } else {
        let Some(trailer) = corrected
            .layout
            .all(Part::Trailer)
            .next()
            .map(|region| region.range.clone())
        else {
            return;
        };
        let places = corrected.further_pictures().unwrap_or_default();
        if places
            .iter()
            .any(|place| place.start < trailer.start || place.end > trailer.end)
        {
            return;
        }
        Appended {
            trailer: corrected.source[trailer.clone()].to_vec(),
            pictures: places
                .into_iter()
                .map(|place| place.start - trailer.start..place.end - trailer.start)
                .collect(),
        }
    };
    if let Some(index) = corrected.layout.all(Part::MultiPicture).next() {
        target
            .carried
            .push(corrected.source[index.range.clone()].to_vec());
    }
    target.appended = Some(appended);
}

/// `corrected`'s models carried into the TIFF `target`, whose IFD0 is its
/// content's own: the Exif and GPS directories, and IFD0's descriptive
/// entries; XMP, IPTC and Photoshop's resources as IFD0's values, IPTC and
/// the resources wherever the file has them, with EXIF or without.
fn carry_into_tiff(corrected: &Record, target: &mut Record) {
    if let Some(source) = &corrected.exif
        && let Some(exif) = target.exif_mut()
    {
        carry_exif(source, exif);
    }
    if let Some(iim) = &corrected.iim {
        target.iim = Some(iim.clone());
        target.changed.insert(Model::Iim);
    }
    if let Some(section) = &corrected.resources {
        target.resources = Some(section.clone());
        target.changed.insert(Model::Resources);
    }
}

/// The metadata of `source` carried into `exif`: the Exif and GPS
/// directories, and IFD0's entries the vocabulary names, each turned into
/// `exif`'s byte order -- not the structure of a TIFF's content, its
/// strips, tiles and pages.
fn carry_exif(source: &Exif, exif: &mut Exif) {
    let (from, to) = (source.order(), exif.order());
    for ifd in [Ifd::Photo, Ifd::Location] {
        if let Some(directory) = source.directory(ifd)
            && let Some(into) = exif.directory_mut(ifd)
        {
            *into = in_order(directory, from, to);
        }
    }
    // A maker note is its maker's bytes: one that follows the structure's
    // byte order without a mark of its own (Canon's, Sony's) cannot be
    // turned, so into the other order it is left out -- and named by the
    // record made -- rather than carried unreadable.
    if from != to
        && let Some(note) = exif.entry(Ifd::Photo, tiff::MAKER_NOTE)
        && !tiff::moves_freely(&note.value)
    {
        exif.remove(Ifd::Photo, tiff::MAKER_NOTE);
    }
    for property in Property::ALL {
        for form in property.forms() {
            if let Form::Exif(Ifd::Image, tag) | Form::Windows(tag) = form
                && let Some(entry) = source.entry(Ifd::Image, *tag)
                && let Some(into) = exif.directory_mut(Ifd::Image)
            {
                let mut entry = Entry {
                    place: None,
                    ..entry.clone()
                };
                turn(&mut entry, from, to);
                into.set(entry);
            }
        }
    }
}

/// `directory` and every directory under it, their values turned from the
/// byte order `from` into `to` ([`turn`]).
fn in_order(directory: &Directory, from: Order, to: Order) -> Directory {
    let mut turned = directory.clone();
    // Walked with a list, not by recursion: the structure read is bounded
    // in its directories and its depth already.
    let mut pending = vec![&mut turned];
    while let Some(Directory {
        entries, pointers, ..
    }) = pending.pop()
    {
        for entry in entries {
            turn(entry, from, to);
        }
        for pointer in pointers {
            pending.extend(pointer.directories.iter_mut());
        }
    }
    turned
}

/// `entry`'s value, written in the byte order `from`, turned into `to`:
/// each element of a kind of several bytes reversed, a rational's
/// numerator and denominator each (TIFF 6.0, section 2); bytes, text and a
/// kind no standard defines stay as they are.
fn turn(entry: &mut Entry, from: Order, to: Order) {
    let element = if matches!(entry.kind, KIND_RATIONAL | KIND_SIGNED_RATIONAL) {
        4
    } else {
        tiff::unit(entry.kind).unwrap_or(1)
    };
    if from != to {
        for bytes in entry.value.chunks_exact_mut(element) {
            bytes.reverse();
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::container::{Format, Part, jpeg};
    use crate::exif::{Exif, Ifd};
    use crate::iptc::{self, Dataset, Iim, resources};
    use crate::semantic::{Class, Form, Property, Value};
    use crate::tiff::{self, Entry, Order};
    use crate::xmp::{self, Packet};
    use crate::{Change, Content, Error, Record, edit, strip, transform};

    // TIFF 6.0's and EXIF 3.0's tags and kinds, Windows' title, and
    // TIFF/EP's IPTC tag.
    const WIDTH: u16 = 0x0100;
    const HEIGHT: u16 = 0x0101;
    const MAKE: u16 = 0x010f;
    const ORIENTATION: u16 = 0x0112;
    const ARTIST: u16 = 0x013b;
    const EXPOSURE_TIME: u16 = 0x829a;
    const WINDOWS_TITLE: u16 = 0x9c9b;
    const RELATED_WIDTH: u16 = 0x1001;
    const LATITUDE_REFERENCE: u16 = 0x0001;
    const LATITUDE: u16 = 0x0002;
    const IPTC_TAG: u16 = 33_723;
    const PIXEL_WIDTH: u16 = 0xa002;
    const ASCII: u16 = 2;
    const SHORT: u16 = 3;
    const UNDEFINED: u16 = 7;

    /// XMP's resource references, `stRef` (XMP Part 1, 8.2.2.9).
    const RESOURCE_REFERENCE: &str = "http://ns.adobe.com/xap/1.0/sType/ResourceRef#";

    /// A JPEG of `segments`, then one scan of two bytes.
    fn jpeg_file(segments: &[Vec<u8>]) -> Vec<u8> {
        let mut file = vec![0xff, 0xd8];
        for segment in segments {
            file.extend_from_slice(segment);
        }
        file.extend_from_slice(&[0xff, 0xda, 0x00, 0x02, 0x12, 0x34, 0xff, 0xd9]);
        file
    }

    /// An XMP segment of the packet `build` makes.
    fn xmp_segment(build: impl FnOnce(&mut Packet)) -> Vec<u8> {
        let mut packet = Packet::default();
        build(&mut packet);
        jpeg::xmp_segment(&packet.written()).expect("a segment")
    }

    /// The IIM of `datasets`.
    fn iim(datasets: &[(iptc::Tag, &str)]) -> Iim {
        Iim {
            datasets: datasets
                .iter()
                .map(|(tag, text)| Dataset {
                    tag: *tag,
                    value: text.as_bytes().to_vec(),
                })
                .collect(),
            padding: 0,
        }
    }

    /// Photoshop's resources holding a `ResolutionInfo` block (0x03ED).
    fn resolution() -> resources::Section {
        resources::Section {
            blocks: vec![resources::Block {
                signature: resources::PHOTOSHOP,
                id: 0x03ed,
                name: Vec::new(),
                data: vec![0, 72, 0, 0, 0, 1, 0, 1, 0, 72, 0, 0, 0, 1, 0, 1],
            }],
            padding: 0,
        }
    }

    /// `section` holding `stream` as its IIM, with its digest.
    fn holding_iim(mut section: resources::Section, stream: &[u8]) -> resources::Section {
        section.set_iim(stream).expect("a digest");
        section
    }

    /// The APP13 segments of `section`.
    fn resources_segment(section: &resources::Section) -> Vec<u8> {
        jpeg::resources_segments(&section.written().expect("resources")).expect("segments")
    }

    /// A little-endian TIFF whose IFD0 holds `entries`, each a tag, a kind
    /// and a value.
    fn tiff_file(entries: &[(u16, u16, Vec<u8>)]) -> Vec<u8> {
        let mut exif = Exif::empty(Order::Little);
        let directory = exif.directory_mut(Ifd::Image).expect("IFD0");
        for (tag, kind, value) in entries {
            let unit = tiff::unit(*kind).expect("a kind");
            directory.set(Entry {
                tag: *tag,
                kind: *kind,
                count: u32::try_from(value.len() / unit).expect("a count"),
                value: value.clone(),
                place: None,
            });
        }
        exif.written().expect("a TIFF").bytes
    }

    /// A PNG of one grey pixel.
    fn png_file() -> Vec<u8> {
        let chunk = |kind: &[u8; 4], data: &[u8]| atomos_png::framed(*kind, data).expect("a chunk");
        let mut file = atomos_png::SIGNATURE.to_vec();
        file.extend(
            atomos_png::Header::new(
                1,
                1,
                8,
                atomos_png::ColourType::Grey,
                atomos_png::Interlace::None,
            )
            .expect("a header PNG allows")
            .framed(),
        );
        file.extend(chunk(b"IDAT", b"pixels"));
        file.extend(chunk(b"IEND", b""));
        file
    }

    /// The record of `source` transformed by `changes` into `content`, of
    /// one pixel.
    fn transformed(source: &[u8], changes: &[Change], content: &[u8]) -> Record {
        transform(
            &Record::read(source).expect("a record"),
            changes,
            Content {
                bytes: content,
                width: 1,
                height: 1,
            },
        )
        .expect("transformed")
    }

    /// `text` as a value.
    fn text(text: &str) -> Value {
        Value::Text(text.to_owned())
    }

    /// An `xmpMM` property of `text`.
    fn media(local: &str, text: &str) -> xmp::Property {
        xmp::Property::new(xmp::XMP_MM, local, xmp::Value::Simple(text.to_owned()))
    }

    /// Whether `text` is `prefix` then a random UUID (RFC 9562, 5.4):
    /// lower-case hexadecimal digits in groups of 8, 4, 4, 4 and 12, the
    /// version 4 and the variant `10` in binary.
    fn is_random_identifier(text: Option<&str>, prefix: &str) -> bool {
        text.and_then(|text| text.strip_prefix(prefix))
            .is_some_and(|uuid| {
                let groups: Vec<&str> = uuid.split('-').collect();
                let lengths: Vec<usize> = groups.iter().map(|group| group.len()).collect();
                lengths == [8, 4, 4, 4, 12]
                    && uuid
                        .chars()
                        .all(|character| matches!(character, '-' | '0'..='9' | 'a'..='f'))
                    && groups[2].starts_with('4')
                    && groups[3].starts_with(['8', '9', 'a', 'b'])
            })
    }

    /// Verifies: REQ-METADATA-18. Technique: partition. Oracle: specification.
    #[test]
    fn a_file_without_models_transformed_into_another_format_is_its_content() {
        let content = png_file();
        let result = transformed(&jpeg_file(&[]), &[Change::Encoded], &content);
        assert_eq!(result.format(), Format::Png);
        assert_eq!(result.written().expect("written").bytes, content);
    }

    /// Verifies: REQ-METADATA-18. Technique: decision-table. Oracle: specification.
    #[test]
    fn a_copy_names_what_it_was_derived_from_and_keeps_its_original_document() {
        // XMP Part 1 (8.6): a copy is a new document derived from the
        // instance and document it was made of; the original document is
        // the first one named, and stays once named.
        let rows = [
            (Some("xmp.did:first"), "xmp.did:first"),
            (None, "xmp.did:old"),
        ];
        for (named, original) in rows {
            let source = jpeg_file(&[xmp_segment(|packet| {
                packet.set(media("InstanceID", "xmp.iid:old"));
                packet.set(media("DocumentID", "xmp.did:old"));
                if let Some(named) = named {
                    packet.set(media("OriginalDocumentID", named));
                }
            })]);
            let result = transformed(&source, &[Change::Copied], &jpeg_file(&[]));
            let packet = result.xmp().expect("XMP");
            let reference = |local: &str, text: &str| {
                xmp::Property::new(
                    RESOURCE_REFERENCE,
                    local,
                    xmp::Value::Simple(text.to_owned()),
                )
            };
            assert_eq!(
                packet
                    .property(xmp::XMP_MM, "DerivedFrom")
                    .map(|property| &property.value),
                Some(&xmp::Value::Structure(vec![
                    reference("instanceID", "xmp.iid:old"),
                    reference("documentID", "xmp.did:old"),
                ]))
            );
            assert_eq!(
                packet.text(xmp::XMP_MM, "OriginalDocumentID"),
                Some(original)
            );
            assert!(is_random_identifier(
                packet.text(xmp::XMP_MM, "DocumentID"),
                "xmp.did:"
            ));
            assert!(is_random_identifier(
                packet.text(xmp::XMP_MM, "InstanceID"),
                "xmp.iid:"
            ));
        }
    }

    /// Verifies: REQ-METADATA-18. Technique: decision-table. Oracle: specification.
    #[test]
    fn a_copy_of_a_file_without_identifiers_derives_from_nothing() {
        let source = jpeg_file(&[xmp_segment(|packet| {
            packet.set_alternative(xmp::DC, "title", xmp::X_DEFAULT, "Harbour");
        })]);
        let result = transformed(&source, &[Change::Copied], &jpeg_file(&[]));
        let packet = result.xmp().expect("XMP");
        assert_eq!(packet.property(xmp::XMP_MM, "DerivedFrom"), None);
        assert_eq!(packet.property(xmp::XMP_MM, "OriginalDocumentID"), None);
        assert!(is_random_identifier(
            packet.text(xmp::XMP_MM, "DocumentID"),
            "xmp.did:"
        ));
        assert!(is_random_identifier(
            packet.text(xmp::XMP_MM, "InstanceID"),
            "xmp.iid:"
        ));
        assert_eq!(result.value(Property::Title), Some(text("Harbour")));
    }

    /// Verifies: REQ-METADATA-18, REQ-METADATA-21. Technique: partition. Oracle: specification.
    #[test]
    fn a_transform_into_a_tiff_carries_every_model_in_the_tiff_s_byte_order() {
        // The camera wrote its EXIF big-endian, the encoder its TIFF
        // little-endian: each value is read in the order of its structure
        // (TIFF 6.0, section 2).
        let mut exif = Exif::empty(Order::Big);
        exif.set_text(Ifd::Image, MAKE, "Camera Maker");
        exif.set_text(Ifd::Image, ARTIST, "Ada");
        exif.set_short(Ifd::Image, ORIENTATION, 6);
        exif.set_windows_text(WINDOWS_TITLE, "Harbour");
        exif.set_fractions(Ifd::Photo, EXPOSURE_TIME, &[(1, 250)]);
        exif.set_short(Ifd::Interoperability, RELATED_WIDTH, 4_000);
        exif.set_text(Ifd::Location, LATITUDE_REFERENCE, "N");
        exif.set_fractions(Ifd::Location, LATITUDE, &[(54, 1), (19, 1), (24, 1)]);
        let caption = iim(&[(iptc::CAPTION, "A harbour")]);
        let source = jpeg_file(&[
            jpeg::exif_segment(&exif.written().expect("an EXIF block").bytes).expect("a segment"),
            xmp_segment(|packet| {
                packet.set_alternative(xmp::DC, "title", xmp::X_DEFAULT, "Harbour");
            }),
            resources_segment(&holding_iim(
                resources::Section::default(),
                &caption.written(),
            )),
        ]);
        let content = tiff_file(&[(WIDTH, SHORT, vec![1, 0]), (HEIGHT, SHORT, vec![1, 0])]);
        let result = transformed(&source, &[Change::Encoded], &content);
        assert_eq!(result.format(), Format::Tiff);
        let carried = result.exif().expect("EXIF");
        assert_eq!(carried.order(), Order::Little);
        assert_eq!(
            carried.text(Ifd::Image, MAKE),
            Some("Camera Maker".to_owned())
        );
        assert_eq!(carried.text(Ifd::Image, ARTIST), Some("Ada".to_owned()));
        assert_eq!(carried.numbers(Ifd::Image, ORIENTATION), Some(vec![6]));
        assert_eq!(
            carried.windows_text(WINDOWS_TITLE),
            Some("Harbour".to_owned())
        );
        assert_eq!(
            carried.fractions(Ifd::Photo, EXPOSURE_TIME),
            Some(vec![(1, 250)])
        );
        assert_eq!(
            carried.numbers(Ifd::Interoperability, RELATED_WIDTH),
            Some(vec![4_000])
        );
        assert_eq!(
            carried.fractions(Ifd::Location, LATITUDE),
            Some(vec![(54, 1), (19, 1), (24, 1)])
        );
        assert_eq!(carried.numbers(Ifd::Image, WIDTH), Some(vec![1]));
        assert_eq!(result.value(Property::Title), Some(text("Harbour")));
        assert_eq!(result.iim(), Some(&caption));
        assert_eq!(
            result
                .resources()
                .map(resources::Section::digest_matches)
                .transpose()
                .ok()
                .flatten(),
            Some(Some(true))
        );
    }

    /// Verifies: REQ-METADATA-18. Technique: partition. Oracle: specification.
    #[test]
    fn a_transform_into_a_tiff_keeps_iptc_and_resources_without_exif() {
        let caption = iim(&[(iptc::CAPTION, "A harbour")]);
        let content = tiff_file(&[(WIDTH, SHORT, vec![1, 0])]);
        let rows = [
            (
                holding_iim(resources::Section::default(), &caption.written()),
                Some(caption),
            ),
            (resolution(), None),
        ];
        for (section, expected) in rows {
            let source = jpeg_file(&[resources_segment(&section)]);
            let result = transformed(&source, &[Change::Encoded], &content);
            assert_eq!(result.resources(), Some(&section));
            assert_eq!(result.iim(), expected.as_ref());
        }
    }

    /// Verifies: REQ-METADATA-13, REQ-METADATA-18. Technique: partition. Oracle: specification.
    #[test]
    fn a_tiff_s_iptc_is_carried_into_a_tiff_as_undefined() {
        // TIFF/EP gives the IPTC tag UNDEFINED, the kind a stream the
        // file did not have is written in.
        let caption = iim(&[(iptc::CAPTION, "A plate")]);
        let source = tiff_file(&[
            (WIDTH, SHORT, vec![2, 0]),
            (ARTIST, ASCII, b"Ada\0".to_vec()),
            (IPTC_TAG, UNDEFINED, caption.written()),
        ]);
        let content = tiff_file(&[(WIDTH, SHORT, vec![1, 0])]);
        let result = transformed(&source, &[Change::Encoded], &content);
        let carried = result.exif().expect("EXIF");
        assert_eq!(
            carried
                .entry(Ifd::Image, IPTC_TAG)
                .map(|entry| (entry.kind, entry.value.clone())),
            Some((UNDEFINED, caption.written()))
        );
        assert_eq!(carried.text(Ifd::Image, ARTIST), Some("Ada".to_owned()));
        assert_eq!(carried.numbers(Ifd::Image, WIDTH), Some(vec![1]));
        assert_eq!(result.iim(), Some(&caption));
        assert_eq!(result.xmp(), None);
    }

    /// Verifies: REQ-METADATA-18. Technique: decision-table. Oracle: specification.
    #[test]
    fn an_icc_profile_is_carried_where_the_content_has_none_and_the_colours_stay() {
        let caption = iim(&[(iptc::CAPTION, "A harbour")]);
        let source = jpeg_file(&[
            jpeg::icc_segments(b"source profile").expect("chunks"),
            resources_segment(&holding_iim(
                resources::Section::default(),
                &caption.written(),
            )),
        ]);
        let own = jpeg_file(&[jpeg::icc_segments(b"content profile").expect("chunks")]);
        let rows = [
            (
                Change::Encoded,
                jpeg_file(&[]),
                Some(b"source profile".as_slice()),
            ),
            (Change::Encoded, own, Some(b"content profile".as_slice())),
            (Change::Converted, jpeg_file(&[]), None),
        ];
        for (change, content, profile) in rows {
            let result = transformed(&source, &[change], &content);
            let written = result.written().expect("written").bytes;
            let payloads: Vec<&[u8]> = result
                .layout()
                .all(Part::Icc)
                .map(|region| jpeg::payload(&written, region))
                .collect();
            assert_eq!(jpeg::icc(&payloads).as_deref(), profile, "{change:?}");
            assert_eq!(result.iim(), Some(&caption));
        }
    }

    /// Verifies: REQ-METADATA-17. Technique: partition. Oracle: specification.
    #[test]
    fn a_strip_leaves_out_an_iim_that_does_not_read_and_keeps_its_resources() {
        // IIM 4.2 (1.5): a dataset begins with the tag marker 0x1C, which
        // `n` is not, so what the stream holds cannot be told.
        let file = jpeg_file(&[resources_segment(&holding_iim(resolution(), b"no IIM"))]);
        let record = Record::read(&file).expect("a record");
        let named: Vec<Part> = record.unreadable().iter().map(|block| block.part).collect();
        assert_eq!(named, [Part::Resources]);
        let stripped = strip(&record, &[Class::Proof])
            .expect("stripped")
            .written()
            .expect("written");
        let again = Record::read(&stripped.bytes).expect("read again");
        assert_eq!(again.resources(), Some(&resolution()));
        assert_eq!(again.unreadable(), []);
        assert_eq!(
            stripped.inverse.applied(&stripped.bytes).expect("applied"),
            file
        );
    }

    /// Verifies: REQ-METADATA-16. Technique: decision-table. Oracle: specification.
    #[test]
    fn an_edit_refuses_a_fixed_property_and_a_value_of_another_shape() {
        let record = Record::read(&jpeg_file(&[])).expect("a record");
        let refused = |property: Property, value: Value| edit(&record, &[(property, Some(value))]);
        assert!(matches!(
            refused(Property::Thumbnails, Value::Present(1)),
            Err(Error::Fixed("thumbnails"))
        ));
        assert!(matches!(
            refused(Property::Title, Value::Rating(1)),
            Err(Error::Shape("title"))
        ));
        // EXIF 3.0 (tag 0x0112) knows the orientations 1 to 8 alone.
        assert!(matches!(
            refused(Property::Orientation, Value::Number(9)),
            Err(Error::Shape("orientation"))
        ));
    }

    /// Verifies: REQ-METADATA-18. Technique: decision-table. Oracle: specification.
    #[test]
    fn a_turn_makes_the_orientation_upright_and_leaves_the_regions_out() {
        // EXIF 3.0 annex H and MWG 2.0 (regions): turned pixels are shown
        // as they are, their size is the content's, and a region named on
        // them is no longer where it was.
        let mut exif = Exif::empty(Order::Big);
        exif.set_short(Ifd::Image, ORIENTATION, 6);
        exif.set_long(Ifd::Photo, PIXEL_WIDTH, 4_000);
        let source = jpeg_file(&[
            jpeg::exif_segment(&exif.written().expect("an EXIF block").bytes).expect("a segment"),
            xmp_segment(|packet| {
                packet.set_alternative(xmp::DC, "title", xmp::X_DEFAULT, "Kept");
                packet.set(xmp::Property::new(
                    xmp::MWG_REGIONS,
                    "Regions",
                    xmp::Value::Structure(vec![xmp::Property::new(
                        xmp::MWG_REGIONS,
                        "RegionList",
                        xmp::Value::Simple("a face".to_owned()),
                    )]),
                ));
            }),
            jpeg::segment(jpeg::COMMENT, b"kept comment").expect("a segment"),
        ]);
        let result = transformed(&source, &[Change::Turned], &jpeg_file(&[]));
        assert_eq!(
            result
                .exif()
                .and_then(|exif| exif.numbers(Ifd::Image, ORIENTATION)),
            Some(vec![1])
        );
        assert_eq!(result.value(Property::Width), Some(Value::Number(1)));
        assert_eq!(result.value(Property::People), None);
        assert_eq!(result.value(Property::Title), Some(text("Kept")));
        assert_eq!(result.value(Property::Comment), Some(text("kept comment")));
    }

    /// The Multi-Picture index segment (CIPA DC-007 5.2.3, big-endian) of
    /// two images: the first of `first` bytes at nought, the second of
    /// `second` bytes at `offset` from the endian field.
    fn picture_index(first: u32, second: u32, offset: u32) -> Vec<u8> {
        let mut payload = b"MPF\0MM\0*\0\0\0\x08".to_vec();
        payload.extend_from_slice(&[0, 1]);
        payload.extend_from_slice(&[0xb0, 0x02, 0, 7, 0, 0, 0, 32, 0, 0, 0, 26]);
        payload.extend_from_slice(&[0; 4]);
        payload.extend_from_slice(&[0; 4]);
        payload.extend_from_slice(&first.to_be_bytes());
        payload.extend_from_slice(&[0; 8]);
        payload.extend_from_slice(&[0; 4]);
        payload.extend_from_slice(&second.to_be_bytes());
        payload.extend_from_slice(&offset.to_be_bytes());
        payload.extend_from_slice(&[0; 4]);
        jpeg::segment(0xe2, &payload).expect("a segment")
    }

    /// A Multi-Picture file: a JPEG of `segments` and an index naming
    /// `second`, appended after it, and then `rest`.
    fn multi_picture(segments: &[Vec<u8>], second: &[u8], rest: &[u8]) -> Vec<u8> {
        let length = |bytes: usize| u32::try_from(bytes).expect("a length");
        let mut all = segments.to_vec();
        all.push(picture_index(0, 0, 0));
        let first = jpeg_file(&all).len();
        // The endian field: after the start, the segments, the index's
        // marker and length and its identifier.
        let endian = 2 + segments.iter().map(Vec::len).sum::<usize>() + 4 + 4;
        all.pop();
        all.push(picture_index(
            length(first),
            length(second.len()),
            length(first - endian),
        ));
        let mut file = jpeg_file(&all);
        file.extend_from_slice(second);
        file.extend_from_slice(rest);
        file
    }

    /// A JPEG whose EXIF holds GPS's latitude, 54 degrees north.
    fn located() -> Vec<u8> {
        let mut exif = Exif::empty(Order::Big);
        exif.set_text(Ifd::Location, LATITUDE_REFERENCE, "N");
        exif.set_fractions(Ifd::Location, LATITUDE, &[(54, 1), (19, 1), (0, 1)]);
        let block = exif.written().expect("EXIF").bytes;
        jpeg_file(&[jpeg::exif_segment(&block).expect("a segment")])
    }

    /// The further images of the JPEG `file`, as records.
    fn further_images(file: &[u8]) -> Vec<Record> {
        let record = Record::read(file).expect("a record");
        record
            .further_pictures()
            .expect("an index")
            .into_iter()
            .map(|place| Record::read(&file[place]).expect("an image"))
            .collect()
    }

    /// Verifies: REQ-METADATA-17. Technique: scenario. Oracle: specification.
    #[test]
    fn a_strip_strips_each_further_image_as_a_record_of_its_own() {
        // A stereo pair whose second image holds the place (CIPA DC-007
        // gives each image its own EXIF): a strip of personal data takes
        // the place out of it too, and the index finds both images again.
        let video = b"a video after the images";
        let file = multi_picture(&[], &located(), video);
        let record = Record::read(&file).expect("a record");
        let held = record.held(&[Class::Personal]);
        assert!(
            held.properties
                .iter()
                .any(|(property, _)| *property == Property::Position)
        );
        assert_eq!(held.unread, [(Part::Trailer, video.len())]);
        let stripped = strip(&record, &[Class::Personal])
            .expect("stripped")
            .written()
            .expect("written")
            .bytes;
        let images = further_images(&stripped);
        assert_eq!(images.len(), 1);
        assert_eq!(images[0].value(Property::Position), None);
        assert!(stripped.ends_with(video));
        // The first image's size is everything before the second.
        let again = Record::read(&stripped).expect("read again");
        let second = again.further_pictures().expect("an index")[0].clone();
        assert_eq!(&stripped[second.start..second.start + 2], [0xff, 0xd8]);
        assert_eq!(second.end, stripped.len() - video.len());
        let held = again.held(&[Class::Personal]);
        assert_eq!(held.properties, []);
        // The video is kept unread, and named so.
        assert_eq!(held.unread, [(Part::Trailer, video.len())]);
        // A further image that does not read cannot be stripped: refused,
        // and named unread until then.
        let broken = multi_picture(&[], b"no picture", b"");
        let record = Record::read(&broken).expect("a record");
        assert_eq!(
            record.held(&[Class::Personal]).unread,
            [(Part::Trailer, 10)]
        );
        assert!(matches!(
            strip(&record, &[Class::Personal]),
            Err(Error::Picture(_))
        ));
        // A further image that indexes images of its own is no image of
        // the standard's: refused at its place, never stripped within.
        let nested = multi_picture(&[], &multi_picture(&[], &located(), b""), b"");
        let record = Record::read(&nested).expect("a record");
        let place = record.further_pictures().expect("an index")[0].clone();
        // Counted unread whole, as the strip refuses it.
        assert_eq!(
            record.held(&[Class::Personal]).unread,
            [(Part::Trailer, place.len())]
        );
        let place = place.start;
        assert!(matches!(
            strip(&record, &[Class::Personal]),
            Err(Error::Picture(at)) if at == place
        ));
    }

    /// Verifies: REQ-METADATA-17. Technique: partition. Oracle: specification.
    #[test]
    fn a_strip_takes_out_every_carrier_no_model_reads() {
        // Photoshop's copy of the EXIF (resource 1058) beside its resolution
        // (1029 in decimal, 0x03ED), which no class holds.
        let mut section = resolution();
        section.blocks.push(resources::Block {
            signature: resources::PHOTOSHOP,
            id: 0x0422,
            name: Vec::new(),
            data: b"a copy of the EXIF".to_vec(),
        });
        let record = Record::read(&jpeg_file(&[resources_segment(&section)])).expect("a record");
        assert_eq!(record.held(&[]).unread, [(Part::Resources, 18)]);
        let stripped = Record::read(
            &strip(&record, &[Class::Personal])
                .expect("stripped")
                .written()
                .expect("written")
                .bytes,
        )
        .expect("read again");
        let ids: Vec<u16> = stripped
            .resources()
            .expect("resources")
            .blocks
            .iter()
            .map(|block| block.id)
            .collect();
        assert_eq!(ids, [0x03ed]);
        assert!(stripped.held(&[]).is_empty());
        // A TIFF's private tags: DNG's private data (50740) goes, its version
        // (50706), which says how the content is read, stays.
        let tiff = tiff_file(&[
            (50_706, 1, vec![1, 4, 0, 0]),
            (50_740, 1, b"serial".to_vec()),
            (MAKE, ASCII, b"Maker\0".to_vec()),
        ]);
        let record = Record::read(&tiff).expect("a record");
        assert_eq!(record.held(&[]).unread, [(Part::Directories, 6)]);
        let stripped = Record::read(
            &strip(&record, &[Class::Personal])
                .expect("stripped")
                .written()
                .expect("written")
                .bytes,
        )
        .expect("read again");
        let exif = stripped.exif().expect("a structure");
        assert!(exif.entry(Ifd::Image, 50_740).is_none());
        assert!(exif.entry(Ifd::Image, 50_706).is_some());
        assert!(stripped.held(&[]).is_empty());
        // A PNG's text under a keyword no property is written in.
        let mut png = png_file();
        let end = png.len() - 12;
        let chunk = crate::container::png::text_chunk("Raw profile type exif", "exif 4 abcd")
            .expect("a chunk");
        png.splice(end..end, chunk);
        let record = Record::read(&png).expect("a record");
        assert_eq!(record.held(&[]).unread, [(Part::Text, 32)]);
        let written = strip(&record, &[Class::Personal])
            .expect("stripped")
            .written()
            .expect("written")
            .bytes;
        assert!(!written.windows(11).any(|window| window == b"exif 4 abcd"));
        assert!(
            Record::read(&written)
                .expect("read again")
                .held(&[])
                .is_empty()
        );
    }

    /// Verifies: REQ-METADATA-17. Technique: boundary. Oracle: specification.
    #[test]
    fn a_strip_refuses_a_tiff_whose_piece_lies_over_its_metadata() {
        // IFD0 at 8 of one strip, at 8 and of 30 bytes: over the directory's
        // table (8 to 38) itself.
        let mut tiff = b"II*\0\x08\0\0\0".to_vec();
        tiff.extend_from_slice(&[2, 0]);
        tiff.extend_from_slice(&[0x11, 0x01, 4, 0, 1, 0, 0, 0, 8, 0, 0, 0]);
        tiff.extend_from_slice(&[0x17, 0x01, 4, 0, 1, 0, 0, 0, 30, 0, 0, 0]);
        tiff.extend_from_slice(&[0; 4]);
        let record = Record::read(&tiff).expect("a record");
        assert!(matches!(
            strip(&record, &[Class::Personal]),
            Err(Error::Overlaid(0x0111))
        ));
        // Laid apart, the same piece is stripped.
        let mut apart = tiff[..8].to_vec();
        apart.extend_from_slice(&[2, 0]);
        apart.extend_from_slice(&[0x11, 0x01, 4, 0, 1, 0, 0, 0, 38, 0, 0, 0]);
        apart.extend_from_slice(&[0x17, 0x01, 4, 0, 1, 0, 0, 0, 4, 0, 0, 0]);
        apart.extend_from_slice(&[0; 4]);
        apart.extend_from_slice(b"data");
        let record = Record::read(&apart).expect("a record");
        assert!(strip(&record, &[Class::Personal]).is_ok());
    }

    /// Verifies: REQ-METADATA-18. Technique: decision-table. Oracle: specification.
    #[test]
    fn the_media_after_the_picture_stay_where_the_pixels_do_and_go_with_their_pointers() {
        // A Motion Photo's XMP (Motion Photo 1.0) and a further image named
        // by the index, then the video.
        let motion = xmp_segment(|packet| {
            packet.set(xmp::Property::new(
                crate::semantic::GOOGLE_CAMERA,
                "MotionPhoto",
                xmp::Value::Simple("1".to_owned()),
            ));
        });
        let second = jpeg_file(&[]);
        let video = b"ftypmp42 a video";
        let file = multi_picture(&[motion], &second, video);
        let content = jpeg_file(&[]);
        // Encoded again, the pixels stay: the media are carried, the index
        // written anew for where the second image now lies.
        let encoded = transformed(&file, &[Change::Encoded], &content)
            .written()
            .expect("written")
            .bytes;
        assert!(encoded.ends_with(video));
        let record = Record::read(&encoded).expect("read");
        let place = record.further_pictures().expect("an index")[0].clone();
        assert_eq!(&encoded[place.clone()], &second[..]);
        assert_eq!(place.end, encoded.len() - video.len());
        assert!(
            record
                .xmp()
                .and_then(|packet| packet.text(crate::semantic::GOOGLE_CAMERA, "MotionPhoto"))
                .is_some()
        );
        // Resized, they go, with the XMP pointing at them; the record made
        // names them.
        let resized = transformed(&file, &[Change::Resized], &content);
        assert_eq!(resized.layout().all(Part::Trailer).count(), 0);
        assert_eq!(resized.layout().all(Part::MultiPicture).count(), 0);
        assert!(
            resized
                .xmp()
                .and_then(|packet| packet.text(crate::semantic::GOOGLE_CAMERA, "MotionPhoto"))
                .is_none()
        );
        for form in [
            Form::Part(Part::MultiPicture),
            Form::Part(Part::Trailer),
            Form::XmpPrefix(crate::semantic::GOOGLE_CAMERA, "MotionPhoto"),
        ] {
            assert!(resized.not_carried().contains(&form), "{form:?}");
        }
    }

    /// Verifies: REQ-METADATA-18. Technique: partition. Oracle: specification.
    #[test]
    fn a_transform_into_a_png_writes_iim_into_xmp_and_names_what_it_cannot_hold() {
        // A city IIM alone holds, and a comment: a PNG holds neither.
        let stream = iim(&[(iptc::CITY, "Kiel")]).written();
        let file = jpeg_file(&[
            resources_segment(&holding_iim(resolution(), &stream)),
            jpeg::segment(0xfe, b"a comment").expect("a segment"),
        ]);
        let result = transformed(&file, &[Change::Encoded], &png_file());
        assert_eq!(result.value(Property::City), Some(text("Kiel")));
        for form in [Form::Iim(iptc::CITY), Form::Part(Part::Comment)] {
            assert!(result.not_carried().contains(&form), "{form:?}");
        }
        assert!(
            !result
                .not_carried()
                .contains(&Form::Xmp(xmp::PHOTOSHOP, "City"))
        );
        // Read, nothing was left out.
        assert_eq!(Record::read(&file).expect("a record").not_carried(), []);
    }

    /// Verifies: REQ-METADATA-17. Technique: partition. Oracle: specification.
    #[test]
    fn held_counts_the_further_images_and_names_every_carrier_kept_unread() {
        // The place in the first image and in the second, a segment no
        // model reads (APP5) and an XMP packet that does not read.
        let mut file = located();
        let first = file.split_off(2);
        let segments = vec![
            jpeg::segment(0xe5, b"a camera's own").expect("a segment"),
            jpeg::xmp_segment(b"<not xml").expect("a segment"),
        ];
        let mut primary = vec![0xff, 0xd8];
        for segment in &segments {
            primary.extend_from_slice(segment);
        }
        primary.extend_from_slice(&first);
        let mut all = segments.clone();
        all.push(first[..first.len() - 8].to_vec());
        let multi = multi_picture(&all, &located(), b"");
        let record = Record::read(&multi).expect("a record");
        let alone = Record::read(&primary).expect("a record");
        let count = |record: &Record| {
            record
                .held(&[Class::Personal])
                .properties
                .iter()
                .find(|(property, _)| *property == Property::Position)
                .map(|(_, count)| *count)
        };
        let once = count(&alone).expect("the place");
        assert_eq!(count(&record), Some(2 * once));
        let parts: Vec<Part> = record
            .held(&[Class::Personal])
            .unread
            .iter()
            .map(|(part, _)| *part)
            .collect();
        assert_eq!(parts, [Part::Xmp, Part::Application]);
        // A stripped record, before it is written, holds its images
        // stripped and nothing unread.
        let stripped = strip(&record, &[Class::Personal]).expect("stripped");
        assert!(stripped.held(&[Class::Personal]).is_empty());
        // A PNG's title is a property's form, read and not unread.
        let mut png = png_file();
        let end = png.len() - 12;
        png.splice(
            end..end,
            crate::container::png::text_chunk("Title", "Harbour").expect("a chunk"),
        );
        let record = Record::read(&png).expect("a record");
        assert_eq!(record.held(&[]).unread, []);
        assert_eq!(record.value(Property::Title), Some(text("Harbour")));
    }

    /// Verifies: REQ-METADATA-17, REQ-METADATA-18. Technique: boundary. Oracle: specification.
    #[test]
    fn an_index_naming_images_outside_the_trailer_is_no_image_after_the_picture() {
        // The index's second image moved into the picture, a trailer after
        // it.
        let mut file = multi_picture(&[], &jpeg_file(&[]), b"after");
        let record = Record::read(&file).expect("a record");
        let index = record
            .layout()
            .all(Part::MultiPicture)
            .next()
            .expect("an index")
            .range
            .clone();
        // The second entry's offset, at 26 + 16 + 8 of the structure after
        // the segment's marker, length and identifier: 8 from the endian
        // field, inside the index itself.
        let offset = index.start + 4 + 4 + 26 + 16 + 8;
        file[offset..offset + 4].copy_from_slice(&[0, 0, 0, 8]);
        let record = Record::read(&file).expect("a record");
        assert!(matches!(
            strip(&record, &[Class::Personal]),
            Err(Error::Picture(_))
        ));
        // Not inside the trailer, it is no image of it: the trailer is the
        // rest, kept unread.
        let trailer = record
            .layout()
            .all(Part::Trailer)
            .next()
            .expect("a trailer")
            .range
            .len();
        assert_eq!(
            record.held(&[Class::Personal]).unread,
            [(Part::Trailer, trailer)]
        );
        // A transform carries no media it cannot place, and names them.
        let encoded = transformed(&file, &[Change::Encoded], &jpeg_file(&[]));
        assert_eq!(encoded.layout().all(Part::Trailer).count(), 0);
        assert!(encoded.not_carried().contains(&Form::Part(Part::Trailer)));
        // An index whose second image is empty and after the file's end
        // names no media: there is no trailer to strip.
        let empty = multi_picture(&[], b"", b"");
        let record = Record::read(&empty).expect("a record");
        assert_eq!(record.layout().all(Part::Trailer).count(), 0);
        assert!(strip(&record, &[Class::Personal]).is_ok());
    }

    /// Verifies: REQ-METADATA-18. Technique: partition. Oracle: specification.
    #[test]
    fn media_after_the_picture_are_carried_without_an_index_into_jpeg_and_png() {
        // A Motion Photo's video with no index (Motion Photo 1.0 needs
        // none): carried after the content's own end.
        let video = b"ftypmp42 a video";
        let mut file = jpeg_file(&[]);
        file.extend_from_slice(video);
        let content = jpeg_file(&[]);
        let encoded = transformed(&file, &[Change::Copied], &content)
            .written()
            .expect("written")
            .bytes;
        assert_eq!(encoded, [&content[..], video].concat());
        // A PNG's bytes after IEND, into a PNG.
        let mut png = png_file();
        png.extend_from_slice(video);
        let encoded = transformed(&png, &[Change::Encoded], &png_file())
            .written()
            .expect("written")
            .bytes;
        assert!(encoded.ends_with(video));
        // A record stripped and transformed before it is written carries its
        // stripped images.
        let multi = multi_picture(&[], &located(), video);
        let stripped =
            strip(&Record::read(&multi).expect("a record"), &[Class::Personal]).expect("stripped");
        let encoded = transform(
            &stripped,
            &[Change::Encoded],
            Content {
                bytes: &content,
                width: 1,
                height: 1,
            },
        )
        .expect("transformed")
        .written()
        .expect("written")
        .bytes;
        assert!(encoded.ends_with(video));
        let images = further_images(&encoded);
        assert_eq!(images.len(), 1);
        assert_eq!(images[0].value(Property::Position), None);
    }

    /// Verifies: REQ-METADATA-18. Technique: partition. Oracle: specification.
    #[test]
    fn iim_s_moment_and_a_value_xmp_holds_too_go_into_a_png_s_xmp() {
        // IIM's date (2:55) alone, and a city both IIM and XMP hold, which
        // IIM gives where no digest says it is in step with the XMP.
        let stream = iim(&[(iptc::DATE_CREATED, "20261224"), (iptc::CITY, "Kiel")]).written();
        let file = jpeg_file(&[
            xmp_segment(|packet| {
                packet.set(xmp::Property::new(
                    xmp::PHOTOSHOP,
                    "City",
                    xmp::Value::Simple("Luebeck".to_owned()),
                ));
            }),
            resources_segment(&resources::Section {
                blocks: vec![resources::Block {
                    signature: resources::PHOTOSHOP,
                    id: resources::IPTC,
                    name: Vec::new(),
                    data: stream,
                }],
                padding: 0,
            }),
        ]);
        let record = Record::read(&file).expect("a record");
        let result = transformed(&file, &[Change::Encoded], &png_file());
        assert_eq!(result.value(Property::City), Some(text("Kiel")));
        assert_eq!(
            result.value(Property::CaptureTime),
            record.value(Property::CaptureTime)
        );
        assert!(result.value(Property::CaptureTime).is_some());
    }

    mod engine {
        //! The engine as its users meet it, on files whose metadata the fixtures
        //! build with the models' own writers, which are the engine's alone: read
        //! into records, changed by the three operations alone, and written -- the
        //! forms of a property kept in step, what was not touched kept byte for
        //! byte, what was stripped gone without a trace, what a change of the
        //! content made untrue corrected, and the inverse delta rebuilding the
        //! file read. What needs no model's writer is the integration tests'
        //! (`tests/engine.rs`).

        use proptest::prelude::*;

        use crate::container::{Part, Region, jpeg};
        use crate::exif::{Exif, Ifd};
        use crate::iptc::{self, Dataset, Iim, resources};
        use crate::semantic::{Altitude, Angle, Class, Clock, Moment, Position, Property, Value};
        use crate::tiff::{Directory, Entry, Order};
        use crate::xmp::{self, ArrayKind, Packet};
        use crate::{Change, Content, Error, Record, edit, strip, transform};

        /// EXIF's tags the fixtures write.
        const IMAGE_DESCRIPTION: u16 = 0x010e;
        const MAKE: u16 = 0x010f;
        const ORIENTATION: u16 = 0x0112;
        const ARTIST: u16 = 0x013b;
        const BODY_SERIAL: u16 = 0xa431;
        const COLOUR_SPACE: u16 = 0xa001;
        const PIXEL_WIDTH: u16 = 0xa002;
        const GPS_LATITUDE_REFERENCE: u16 = 0x0001;
        const GPS_LATITUDE: u16 = 0x0002;

        /// A JPEG of `segments`, then one scan of two bytes, then `trailer` after
        /// its end.
        fn jpeg(segments: &[Vec<u8>], trailer: &[u8]) -> Vec<u8> {
            let mut file = vec![0xff, 0xd8];
            for segment in segments {
                file.extend_from_slice(segment);
            }
            file.extend_from_slice(&[0xff, 0xda, 0x00, 0x02, 0x12, 0x34, 0xff, 0xd9]);
            file.extend_from_slice(trailer);
            file
        }

        /// An EXIF segment of the block `build` makes.
        fn exif_segment(build: impl FnOnce(&mut Exif)) -> Vec<u8> {
            let mut exif = Exif::empty(Order::Big);
            build(&mut exif);
            jpeg::exif_segment(&exif.written().expect("an EXIF block").bytes).expect("a segment")
        }

        /// An XMP segment of the packet `build` makes.
        fn xmp_segment(build: impl FnOnce(&mut Packet)) -> Vec<u8> {
            let mut packet = Packet::default();
            build(&mut packet);
            jpeg::xmp_segment(&packet.written()).expect("a segment")
        }

        /// The digest of Photoshop's resources: the MD5 of the IIM, another, or
        /// none.
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        enum Digest {
            Matching,
            Stale,
            Absent,
        }

        /// An APP13 segment of the IIM of `datasets`, with `digest`.
        fn iim_segment(datasets: &[(iptc::Tag, &str)], digest: Digest) -> Vec<u8> {
            let iim = Iim {
                datasets: datasets
                    .iter()
                    .map(|(tag, text)| Dataset {
                        tag: *tag,
                        value: text.as_bytes().to_vec(),
                    })
                    .collect(),
                padding: 0,
            };
            let mut section = resources::Section::default();
            section.set_iim(&iim.written()).expect("a digest");
            match digest {
                Digest::Matching => {}
                Digest::Stale => {
                    for block in &mut section.blocks {
                        if block.id == resources::IPTC_DIGEST {
                            block.data = vec![0; 16];
                        }
                    }
                }
                Digest::Absent => section
                    .blocks
                    .retain(|block| block.id != resources::IPTC_DIGEST),
            }
            jpeg::resources_segments(&section.written().expect("resources")).expect("segments")
        }

        /// A comment segment of `text`.
        fn comment(text: &str) -> Vec<u8> {
            jpeg::segment(jpeg::COMMENT, text.as_bytes()).expect("a segment")
        }

        /// The bytes of the regions of `parts`, in order: what an operation that
        /// touches none of them leaves as it was.
        fn regions_of(file: &[u8], parts: &[Part]) -> Vec<Vec<u8>> {
            let record = Record::read(file).expect("a record");
            record
                .layout()
                .regions
                .iter()
                .filter(|region| parts.contains(&region.part))
                .map(|region| file[region.range.clone()].to_vec())
                .collect()
        }

        /// Whether `haystack` holds `needle`.
        fn holds(haystack: &[u8], needle: &[u8]) -> bool {
            haystack
                .windows(needle.len())
                .any(|window| window == needle)
        }

        /// `text` as a value.
        fn text_value(text: &str) -> Value {
            Value::Text(text.to_owned())
        }

        /// A camera's file: EXIF, XMP and IIM, each holding the description and
        /// the creator, a comment, an application segment no model reads, and an
        /// ICC profile.
        fn camera() -> Vec<u8> {
            jpeg(
                &[
                    exif_segment(|exif| {
                        exif.set_text(Ifd::Image, MAKE, "Camera Maker");
                        exif.set_text(Ifd::Image, IMAGE_DESCRIPTION, "A harbour");
                        exif.set_text(Ifd::Image, ARTIST, "Ada");
                        exif.set_short(Ifd::Image, ORIENTATION, 6);
                        exif.set_text(Ifd::Photo, BODY_SERIAL, "SN-4711");
                    }),
                    xmp_segment(|packet| {
                        packet.set_alternative(xmp::DC, "description", xmp::X_DEFAULT, "A harbour");
                        packet.set_texts(xmp::DC, "creator", ArrayKind::Seq, &["Ada"]);
                        packet.set_alternative(xmp::DC, "title", xmp::X_DEFAULT, "Harbour");
                    }),
                    iim_segment(
                        &[
                            (iptc::CAPTION, "A harbour"),
                            (iptc::BYLINE, "Ada"),
                            (iptc::OBJECT_NAME, "Harbour"),
                        ],
                        Digest::Matching,
                    ),
                    jpeg::icc_segments(b"a profile of the content").expect("chunks"),
                    jpeg::segment(0xea, b"VENDOR\0unknown").expect("a segment"),
                    comment("written by a camera"),
                ],
                b"",
            )
        }

        /// Verifies: REQ-METADATA-15. Technique: decision-table. Oracle: specification.
        #[test]
        fn reading_order_follows_exif_and_the_iim_digest() {
            // (EXIF present, digest) -> the form the description is read from.
            let rows = [
                (true, Digest::Matching, "exif"),
                (true, Digest::Stale, "exif"),
                (false, Digest::Matching, "xmp"),
                (false, Digest::Stale, "iim"),
                (false, Digest::Absent, "iim"),
            ];
            for (with_exif, digest, expected) in rows {
                let mut segments = Vec::new();
                if with_exif {
                    segments.push(exif_segment(|exif| {
                        exif.set_text(Ifd::Image, IMAGE_DESCRIPTION, "exif");
                    }));
                }
                segments.push(xmp_segment(|packet| {
                    packet.set_alternative(xmp::DC, "description", xmp::X_DEFAULT, "xmp");
                }));
                segments.push(iim_segment(&[(iptc::CAPTION, "iim")], digest));
                let record = Record::read(&jpeg(&segments, b"")).expect("a record");
                assert_eq!(
                    record.value(Property::Description),
                    Some(text_value(expected)),
                    "{with_exif} {digest:?}"
                );
            }
            // IIM is read where no other form holds the property, whatever its
            // digest says.
            let record = Record::read(&jpeg(
                &[iim_segment(&[(iptc::CITY, "Kiel")], Digest::Matching)],
                b"",
            ))
            .expect("a record");
            assert_eq!(record.value(Property::City), Some(text_value("Kiel")));
        }

        /// Verifies: REQ-METADATA-16. Technique: partition. Oracle: specification.
        #[test]
        fn an_edit_changes_every_form_present_and_no_other_region() {
            let file = camera();
            let record = Record::read(&file).expect("a record");
            let creators = Value::Texts(vec!["Grace".to_owned(), "Alan".to_owned()]);
            let edited =
                edit(&record, &[(Property::Creator, Some(creators.clone()))]).expect("edited");
            let written = edited.written().expect("written");
            let again = Record::read(&written.bytes).expect("read again");
            assert_eq!(again.value(Property::Creator), Some(creators));
            assert_eq!(
                again.exif().and_then(|exif| exif.text(Ifd::Image, ARTIST)),
                Some("Grace; Alan".to_owned())
            );
            assert_eq!(
                again.xmp().map(|packet| packet.texts(xmp::DC, "creator")),
                Some(vec!["Grace", "Alan"])
            );
            assert_eq!(
                again.iim().map(|iim| iim.texts(iptc::BYLINE)),
                Some(vec!["Grace".to_owned(), "Alan".to_owned()])
            );
            // The digest is the MD5 of the IIM written.
            assert_eq!(
                again
                    .resources()
                    .map(resources::Section::digest_matches)
                    .transpose()
                    .ok()
                    .flatten(),
                Some(Some(true))
            );
            // Every other property reads as it did.
            let others = |record: &Record| {
                record
                    .values()
                    .into_iter()
                    .filter(|(property, _)| *property != Property::Creator)
                    .collect::<Vec<_>>()
            };
            assert_eq!(others(&again), others(&record));
            // What no form of the creator is in stays byte for byte.
            let kept = [
                Part::Content,
                Part::Icc,
                Part::Application,
                Part::Comment,
                Part::Framing,
            ];
            assert_eq!(regions_of(&written.bytes, &kept), regions_of(&file, &kept));
            // A record left alone is written as it was read.
            assert_eq!(record.written().expect("written").bytes, file);
        }

        /// Verifies: REQ-METADATA-16. Technique: partition. Oracle: specification.
        #[test]
        fn a_capture_time_and_a_place_are_written_into_every_form() {
            let moment = Moment {
                year: 2026,
                month: Some(12),
                day: Some(24),
                clock: Some(Clock {
                    hour: 18,
                    minute: 30,
                    second: Some(5),
                    fraction: None,
                }),
                offset: Some(60),
            };
            let position = Position {
                latitude: Angle::from_nanodegrees(54_323_293_000),
                longitude: Angle::from_nanodegrees(10_122_765_000),
                altitude: Some(Altitude::from_millimetres(12_000)),
            };
            let record = Record::read(&camera()).expect("a record");
            let edited = edit(
                &record,
                &[
                    (Property::CaptureTime, Some(Value::Moment(moment.clone()))),
                    (Property::Position, Some(Value::Position(position))),
                ],
            )
            .expect("edited");
            let again =
                Record::read(&edited.written().expect("written").bytes).expect("read again");
            assert_eq!(
                again.value(Property::CaptureTime),
                Some(Value::Moment(moment))
            );
            let exif = again.exif().expect("EXIF");
            assert_eq!(
                exif.text(Ifd::Photo, 0x9003),
                Some("2026:12:24 18:30:05".to_owned())
            );
            assert_eq!(exif.text(Ifd::Photo, 0x9011), Some("+01:00".to_owned()));
            assert_eq!(
                again.iim().map(|iim| iim.texts(iptc::DATE_CREATED)),
                Some(vec!["20261224".to_owned()])
            );
            assert!(
                again
                    .xmp()
                    .and_then(|packet| packet.text(xmp::EXIF, "GPSLatitude"))
                    .is_some()
            );
            let Some(Value::Position(read)) = again.value(Property::Position) else {
                panic!("no position read back");
            };
            assert!((read.latitude.nanodegrees() - position.latitude.nanodegrees()).abs() < 1_000);
            assert!(
                (read.longitude.nanodegrees() - position.longitude.nanodegrees()).abs() < 1_000
            );
            // Taken out, the place leaves every form.
            let unplaced = edit(&again, &[(Property::Position, None)]).expect("edited");
            let unplaced =
                Record::read(&unplaced.written().expect("written").bytes).expect("read again");
            assert_eq!(unplaced.value(Property::Position), None);
            assert!(
                unplaced
                    .exif()
                    .is_some_and(|exif| exif.directory(Ifd::Location).is_none())
            );
        }

        /// Verifies: REQ-METADATA-16. Technique: decision-table. Oracle: specification.
        #[test]
        fn an_edit_refuses_a_fixed_property_and_a_foreign_shape() {
            let record = Record::read(&camera()).expect("a record");
            let refusals = [
                (Property::CameraMake, Some(text_value("Other"))),
                (Property::Thumbnails, None),
                (Property::Title, Some(Value::Rating(1))),
                (Property::Rating, Some(Value::Rating(6))),
                (Property::Orientation, Some(Value::Number(9))),
                (Property::Orientation, Some(Value::Number(0))),
            ];
            for (property, value) in refusals {
                let refused = edit(&record, &[(property, value.clone())]);
                assert!(
                    matches!(refused, Err(Error::Fixed(_) | Error::Shape(_))),
                    "{property:?} {value:?}"
                );
            }
            let turned =
                edit(&record, &[(Property::Orientation, Some(Value::Number(8)))]).expect("edited");
            assert_eq!(turned.orientation().exif(), 8);
        }

        /// Verifies: REQ-METADATA-16. Technique: partition. Oracle: specification.
        #[test]
        fn a_value_exif_cannot_hold_goes_into_xmp_instead() {
            // EXIF's Rating holds 0 to 5 alone, and its DateTimeOriginal a time to
            // the second: a rejection, or a time to the minute, is held by XMP.
            let file = jpeg(
                &[exif_segment(|exif| {
                    exif.set_short(Ifd::Image, 0x4746, 3);
                    exif.set_text(Ifd::Photo, 0x9003, "2026:12:24 18:30:05");
                })],
                b"",
            );
            let record = Record::read(&file).expect("a record");
            let minute = Moment {
                year: 2026,
                month: Some(12),
                day: Some(24),
                clock: Some(Clock {
                    hour: 18,
                    minute: 30,
                    second: None,
                    fraction: None,
                }),
                offset: None,
            };
            let edited = edit(
                &record,
                &[
                    (Property::Rating, Some(Value::Rating(-1))),
                    (Property::CaptureTime, Some(Value::Moment(minute.clone()))),
                ],
            )
            .expect("edited");
            let again =
                Record::read(&edited.written().expect("written").bytes).expect("read again");
            assert_eq!(again.value(Property::Rating), Some(Value::Rating(-1)));
            assert_eq!(
                again.value(Property::CaptureTime),
                Some(Value::Moment(minute))
            );
            let exif = again.exif().expect("EXIF");
            assert_eq!(exif.entry(Ifd::Image, 0x4746), None);
            assert_eq!(exif.entry(Ifd::Photo, 0x9003), None);
        }

        /// Verifies: REQ-METADATA-16. Technique: metamorphic. Oracle: metamorphic relation.
        #[test]
        fn an_edit_and_its_reverse_give_the_same_bytes_again() {
            // A file the engine wrote is its fixed point: an edit and the edit
            // back write it again, byte for byte.
            let record = Record::read(&camera()).expect("a record");
            let canonical = edit(&record, &[(Property::Title, Some(text_value("Harbour")))])
                .expect("edited")
                .written()
                .expect("written")
                .bytes;
            let start = Record::read(&canonical).expect("a record");
            for (property, value) in [
                (Property::Title, text_value("Lighthouse")),
                (Property::Creator, Value::Texts(vec!["Grace".to_owned()])),
                (
                    Property::Keywords,
                    Value::Texts(vec!["sea".to_owned(), "dawn".to_owned()]),
                ),
            ] {
                let before = start.value(property);
                let there = edit(&start, &[(property, Some(value))]).expect("edited");
                let there =
                    Record::read(&there.written().expect("written").bytes).expect("a record");
                let back = edit(&there, &[(property, before)]).expect("edited back");
                assert_eq!(
                    back.written().expect("written").bytes,
                    canonical,
                    "{property:?}"
                );
            }
        }

        /// Verifies: REQ-METADATA-17. Technique: partition. Oracle: specification.
        #[test]
        fn a_strip_of_personal_data_leaves_no_byte_of_it() {
            let file = jpeg(
                &[
                    exif_segment(|exif| {
                        exif.set_text(Ifd::Image, MAKE, "Camera Maker");
                        exif.set_text(Ifd::Image, ARTIST, "Secret Artist");
                        exif.set_text(Ifd::Photo, BODY_SERIAL, "Secret-4711");
                        exif.set_text(Ifd::Location, GPS_LATITUDE_REFERENCE, "N");
                        exif.set_fractions(
                            Ifd::Location,
                            GPS_LATITUDE,
                            &[(54, 1), (19, 1), (2_400, 100)],
                        );
                    }),
                    xmp_segment(|packet| {
                        packet.set_texts(xmp::DC, "creator", ArrayKind::Seq, &["Secret Artist"]);
                        packet.set(xmp::Property::new(
                            xmp::PHOTOSHOP,
                            "City",
                            xmp::Value::Simple("Secretville".to_owned()),
                        ));
                        packet.set(xmp::Property::new(
                            xmp::EXIF,
                            "GPSLatitude",
                            xmp::Value::Simple("54,19.4N".to_owned()),
                        ));
                        packet.set(xmp::Property::new(
                            xmp::IPTC_CORE,
                            "CreatorContactInfo",
                            xmp::Value::Structure(vec![xmp::Property::new(
                                xmp::IPTC_CORE,
                                "CiEmailWork",
                                xmp::Value::Simple("Secret mailbox".to_owned()),
                            )]),
                        ));
                        packet.set_alternative(xmp::DC, "title", xmp::X_DEFAULT, "Kept title");
                        packet.set(xmp::Property::new(
                            xmp::XMP_NOTE,
                            "HasExtendedXMP",
                            xmp::Value::Simple("0123456789ABCDEF0123456789ABCDEF".to_owned()),
                        ));
                    }),
                    iim_segment(
                        &[
                            (iptc::CITY, "Secretville"),
                            (iptc::BYLINE, "Secret Artist"),
                            (iptc::OBJECT_NAME, "Kept title"),
                        ],
                        Digest::Matching,
                    ),
                    // An Extended XMP the packet's GUID does not name: unreadable.
                    jpeg::extended_xmp_segments(
                        b"FEDCBA9876543210FEDCBA9876543210",
                        b"Secret extension",
                    )
                    .expect("segments"),
                ],
                b"",
            );
            let record = Record::read(&file).expect("a record");
            assert!(
                record
                    .unreadable()
                    .iter()
                    .any(|block| block.part == Part::ExtendedXmp)
            );
            assert!(record.held(&[Class::Personal]).properties.len() >= 4);
            let stripped = strip(&record, &[Class::Personal])
                .expect("stripped")
                .written()
                .expect("written");
            assert!(!holds(&stripped.bytes, b"Secret"), "a personal byte stayed");
            // GPS's rationals are gone too: 54/1 is nowhere.
            assert!(!holds(&stripped.bytes, &[0, 0, 0, 54, 0, 0, 0, 1]));
            let again = Record::read(&stripped.bytes).expect("read again");
            assert!(again.held(&[Class::Personal]).is_empty());
            assert_eq!(
                again.value(Property::CameraMake),
                Some(text_value("Camera Maker"))
            );
            assert_eq!(again.value(Property::Title), Some(text_value("Kept title")));
            // The IIM left is the IIM the digest names.
            assert_eq!(
                again
                    .resources()
                    .map(resources::Section::digest_matches)
                    .transpose()
                    .ok()
                    .flatten(),
                Some(Some(true))
            );
            // What it removed the inverse delta brings back.
            assert_eq!(
                stripped.inverse.applied(&stripped.bytes).expect("applied"),
                file
            );
        }

        /// Verifies: REQ-METADATA-17. Technique: partition. Oracle: specification.
        #[test]
        fn a_strip_of_technical_data_keeps_what_shows_the_content() {
            let record = Record::read(&camera()).expect("a record");
            let stripped = strip(&record, &[Class::Technical, Class::Derived, Class::Proof])
                .expect("stripped");
            let again =
                Record::read(&stripped.written().expect("written").bytes).expect("read again");
            assert_eq!(again.value(Property::CameraMake), None);
            assert_eq!(again.orientation().exif(), 6);
            assert!(again.layout().all(Part::Icc).next().is_some());
            assert_eq!(
                again.value(Property::Description),
                Some(text_value("A harbour"))
            );
        }

        /// Verifies: REQ-METADATA-12. Technique: boundary. Oracle: specification.
        #[test]
        fn xmp_moves_into_an_extension_one_byte_past_the_standard_limit() {
            let mut probe = Packet::default();
            probe.set_alternative(xmp::DC, "title", xmp::X_DEFAULT, "a");
            let length = 65_502 - (probe.written().len() - 1);
            for (title_length, extended) in [(length, false), (length + 1, true)] {
                let title = "a".repeat(title_length);
                let record = Record::read(&jpeg(&[], b"")).expect("a record");
                let edited =
                    edit(&record, &[(Property::Title, Some(text_value(&title)))]).expect("edited");
                let written = edited.written().expect("written");
                let again = Record::read(&written.bytes).expect("read again");
                assert_eq!(
                    again.layout().all(Part::ExtendedXmp).next().is_some(),
                    extended,
                    "{title_length}"
                );
                assert_eq!(again.value(Property::Title), Some(text_value(&title)));
                assert_eq!(again.unreadable(), []);
                let standard = again.layout().all(Part::Xmp).next().expect("a packet");
                assert!(jpeg::payload(&written.bytes, standard).len() <= jpeg::XMP.len() + 65_502);
            }
        }

        /// The payload of a Multi-Picture Format index of two images, the second
        /// at `offset` from the MP endian field.
        fn multi_picture(offset: u32) -> Vec<u8> {
            let mut payload = b"MPF\0MM\0*\0\0\0\x08".to_vec();
            // One entry, MPEntry: UNDEFINED, 32 bytes at 26.
            payload
                .extend_from_slice(&[0, 1, 0xb0, 0x02, 0, 7, 0, 0, 0, 32, 0, 0, 0, 26, 0, 0, 0, 0]);
            for image_offset in [0, offset] {
                payload.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 9]);
                payload.extend_from_slice(&image_offset.to_be_bytes());
                payload.extend_from_slice(&[0, 0, 0, 0]);
            }
            payload
        }

        /// Where the second image of the index at `region` of `file` begins.
        fn second_image(file: &[u8], region: &Region) -> usize {
            let payload = jpeg::payload(file, region);
            let base = region.range.end - payload.len() + 4;
            // The second entry's offset: at 26 + 16 + 8 in the structure, which
            // begins after `MPF\0`.
            let offset = u32::from_be_bytes(payload[54..58].try_into().expect("four bytes"));
            base + usize::try_from(offset).expect("an offset")
        }

        /// Verifies: REQ-METADATA-5, REQ-METADATA-6. Technique: boundary. Oracle: specification.
        #[test]
        fn a_grown_exif_block_moves_the_multi_picture_offsets() {
            let second = jpeg(&[], b"");
            let build = |offset: u32| {
                jpeg(
                    &[
                        exif_segment(|exif| exif.set_text(Ifd::Image, IMAGE_DESCRIPTION, "short")),
                        jpeg::segment(jpeg::APP2, &multi_picture(offset)).expect("a segment"),
                    ],
                    &second,
                )
            };
            // The offset is measured from the MP endian field to the second
            // image, after the first's end.
            let first = build(0);
            let record = Record::read(&first).expect("a record");
            let index = record
                .layout()
                .all(Part::MultiPicture)
                .next()
                .expect("an index")
                .clone();
            let base = index.range.end - jpeg::payload(&first, &index).len() + 4;
            let file = build(u32::try_from(first.len() - second.len() - base).expect("an offset"));
            let record = Record::read(&file).expect("a record");
            let index = record
                .layout()
                .all(Part::MultiPicture)
                .next()
                .expect("an index")
                .clone();
            assert_eq!(&file[second_image(&file, &index)..], second.as_slice());
            let grown = edit(
                &record,
                &[(
                    Property::Description,
                    Some(text_value(&"long ".repeat(100))),
                )],
            )
            .expect("edited");
            let written = grown.written().expect("written");
            let again = Record::read(&written.bytes).expect("read again");
            let index = again
                .layout()
                .all(Part::MultiPicture)
                .next()
                .expect("an index");
            assert!(written.bytes.len() > file.len());
            assert_eq!(
                &written.bytes[second_image(&written.bytes, index)..],
                second.as_slice()
            );
            // The data after the end stays at the end, byte for byte.
            assert!(written.bytes.ends_with(&second));
            assert_eq!(
                written.inverse.applied(&written.bytes).expect("applied"),
                file
            );
        }

        /// Verifies: REQ-METADATA-19. Technique: partition. Oracle: specification.
        #[test]
        fn an_unreadable_block_is_named_and_carried_byte_for_byte() {
            let broken =
                jpeg::segment(jpeg::APP1, b"Exif\0\0MM\0*\0\0\xff\xff").expect("a segment");
            // A second packet, which readers do not read.
            let further = xmp_segment(|packet| {
                packet.set_alternative(xmp::DC, "title", xmp::X_DEFAULT, "Second");
            });
            let file = jpeg(&[broken.clone(), xmp_segment(|_| {}), further.clone()], b"");
            let record = Record::read(&file).expect("a record");
            let named: Vec<Part> = record.unreadable().iter().map(|block| block.part).collect();
            assert_eq!(named, [Part::Exif, Part::Xmp]);
            assert_ne!(record.unreadable()[0].reason, "");
            assert_eq!(
                record.unreadable()[1].reason,
                "a further XMP block, which readers do not read"
            );
            assert_eq!(record.value(Property::Title), None);
            // An edit of what EXIF would hold leaves the block as it is, and
            // never writes a second one; the further packet stays as it was.
            let edited = edit(
                &record,
                &[(Property::Description, Some(text_value("A harbour")))],
            )
            .expect("edited");
            let written = edited.written().expect("written");
            assert!(holds(&written.bytes, &broken));
            assert!(holds(&written.bytes, &further));
            let again = Record::read(&written.bytes).expect("read again");
            assert_eq!(again.layout().all(Part::Exif).count(), 1);
            assert_eq!(
                again.value(Property::Description),
                Some(text_value("A harbour"))
            );
            // A strip leaves them out: what they hold cannot be told.
            for class in [Class::Personal, Class::Technical] {
                let stripped = strip(&record, &[class])
                    .expect("stripped")
                    .written()
                    .expect("written");
                assert!(!holds(&stripped.bytes, &broken) && !holds(&stripped.bytes, &further));
            }
        }

        /// The record of a JPEG holding the metadata a camera and an editor wrote,
        /// transformed by `changes` into a plain JPEG of 300 by 400 pixels.
        fn transformed(changes: &[Change]) -> Record {
            let exif = {
                let mut exif = Exif::empty(Order::Little);
                exif.set_short(Ifd::Image, ORIENTATION, 6);
                exif.set_long(Ifd::Photo, PIXEL_WIDTH, 4_000);
                exif.set_short(Ifd::Photo, COLOUR_SPACE, 1);
                exif.set_text(Ifd::Image, MAKE, "Camera Maker");
                let mut structure = exif.structure().clone();
                structure.chain.push(Directory {
                    entries: vec![Entry {
                        tag: 0x0103,
                        kind: 3,
                        count: 1,
                        value: vec![6, 0],
                        place: None,
                    }],
                    ..Directory::default()
                });
                Exif::read(&structure.written(&[]).expect("written").bytes).expect("an EXIF block")
            };
            let source = jpeg(
                &[
                    jpeg::exif_segment(&exif.written().expect("written").bytes).expect("a segment"),
                    xmp_segment(|packet| {
                        packet.set_alternative(xmp::DC, "title", xmp::X_DEFAULT, "Kept");
                        packet.set(xmp::Property::new(
                            xmp::CRS,
                            "Exposure2012",
                            xmp::Value::Simple("+0.5".to_owned()),
                        ));
                        packet.set(xmp::Property::new(
                            xmp::MWG_REGIONS,
                            "Regions",
                            xmp::Value::Structure(vec![xmp::Property::new(
                                xmp::MWG_REGIONS,
                                "RegionList",
                                xmp::Value::Simple("a face".to_owned()),
                            )]),
                        ));
                        packet.set(xmp::Property::new(
                            xmp::XMP_MM,
                            "InstanceID",
                            xmp::Value::Simple("xmp.iid:old".to_owned()),
                        ));
                        packet.set(xmp::Property::new(
                            xmp::XMP_MM,
                            "DocumentID",
                            xmp::Value::Simple("xmp.did:old".to_owned()),
                        ));
                    }),
                    comment("kept comment"),
                ],
                b"",
            );
            let record = Record::read(&source).expect("a record");
            assert!(record.value(Property::Thumbnails).is_some());
            let content = jpeg(&[], b"");
            transform(
                &record,
                changes,
                Content {
                    bytes: &content,
                    width: 300,
                    height: 400,
                },
            )
            .expect("transformed")
        }

        /// Verifies: REQ-METADATA-18. Technique: decision-table. Oracle: specification.
        #[test]
        fn a_transform_corrects_what_the_change_made_untrue() {
            let instance = |record: &Record| {
                record
                    .xmp()
                    .and_then(|packet| packet.text(xmp::XMP_MM, "InstanceID"))
                    .map(str::to_owned)
            };
            // Turned and copied.
            let turned = transformed(&[Change::Turned, Change::Copied]);
            assert_eq!(turned.orientation().exif(), 1);
            assert_eq!(turned.value(Property::Width), Some(Value::Number(300)));
            assert_eq!(turned.value(Property::Thumbnails), None);
            assert_eq!(turned.value(Property::DevelopSettings), None);
            assert_eq!(turned.value(Property::People), None);
            assert_eq!(turned.value(Property::Title), Some(text_value("Kept")));
            assert_eq!(
                turned.value(Property::CameraMake),
                Some(text_value("Camera Maker"))
            );
            assert_eq!(
                turned.value(Property::ColourSpace),
                Some(text_value("sRGB"))
            );
            let new_instance = instance(&turned).expect("an instance");
            assert!(new_instance.starts_with("xmp.iid:") && new_instance != "xmp.iid:old");
            let packet = turned.xmp().expect("XMP");
            assert_ne!(packet.text(xmp::XMP_MM, "DocumentID"), Some("xmp.did:old"));
            assert_eq!(
                packet.text(xmp::XMP_MM, "OriginalDocumentID"),
                Some("xmp.did:old")
            );
            assert!(packet.property(xmp::XMP_MM, "DerivedFrom").is_some());
            assert_eq!(
                turned.value(Property::Comment),
                Some(text_value("kept comment"))
            );
            // Converted: the colour space goes, the regions on the picture stay.
            let converted = transformed(&[Change::Converted]);
            assert_eq!(converted.value(Property::ColourSpace), None);
            assert_eq!(converted.orientation().exif(), 6);
            assert!(converted.value(Property::People).is_some());
            assert_eq!(
                converted
                    .xmp()
                    .and_then(|packet| packet.text(xmp::XMP_MM, "DocumentID")),
                Some("xmp.did:old")
            );
            // Encoded again: the pixels are the same, and so are their copies.
            let encoded = transformed(&[Change::Encoded]);
            assert!(encoded.value(Property::Thumbnails).is_some());
            assert!(encoded.value(Property::DevelopSettings).is_some());
            assert_ne!(instance(&encoded).as_deref(), Some("xmp.iid:old"));
        }

        /// Verifies: REQ-METADATA-15, REQ-METADATA-13. Technique: scenario. Oracle: specification.
        #[test]
        fn a_digest_written_anew_changes_no_value_read() {
            // No digest: IIM is read before XMP (MWG 2.0, 4.1.2), so the city is
            // Paris and the capture date 2020-01-01. An edit of the title writes
            // the IIM and a digest that says XMP is in step: XMP is first brought
            // into step, so that every value still reads as it did.
            let file = jpeg(
                &[
                    xmp_segment(|packet| {
                        packet.set(xmp::Property::new(
                            xmp::PHOTOSHOP,
                            "City",
                            xmp::Value::Simple("Berlin".to_owned()),
                        ));
                        packet.set(xmp::Property::new(
                            xmp::PHOTOSHOP,
                            "DateCreated",
                            xmp::Value::Simple("2021-05-05".to_owned()),
                        ));
                    }),
                    iim_segment(
                        &[(iptc::CITY, "Paris"), (iptc::DATE_CREATED, "20200101")],
                        Digest::Absent,
                    ),
                ],
                b"",
            );
            let record = Record::read(&file).expect("a record");
            let before = record.values();
            assert_eq!(record.value(Property::City), Some(text_value("Paris")));
            let edited =
                edit(&record, &[(Property::Title, Some(text_value("Harbour")))]).expect("edited");
            let again =
                Record::read(&edited.written().expect("written").bytes).expect("read again");
            let mut expected = before;
            expected.push((Property::Title, text_value("Harbour")));
            expected.sort_by_key(|(property, _)| *property);
            assert_eq!(again.values(), expected);
            assert_eq!(
                again
                    .xmp()
                    .and_then(|packet| packet.text(xmp::PHOTOSHOP, "City")),
                Some("Paris")
            );
            assert_eq!(
                again
                    .xmp()
                    .and_then(|packet| packet.text(xmp::PHOTOSHOP, "DateCreated")),
                Some("2020-01-01")
            );
            assert_eq!(
                again
                    .resources()
                    .map(resources::Section::digest_matches)
                    .transpose()
                    .ok()
                    .flatten(),
                Some(Some(true))
            );
        }

        /// Verifies: REQ-METADATA-13, REQ-METADATA-17. Technique: partition. Oracle: specification.
        #[test]
        fn a_further_iim_block_goes_when_the_iim_is_written() {
            // Two IPTC resources: readers read the first; the second, holding a
            // city, goes with the IIM written anew.
            let stream = |datasets: &[(iptc::Tag, &str)]| {
                Iim {
                    datasets: datasets
                        .iter()
                        .map(|(tag, text)| Dataset {
                            tag: *tag,
                            value: text.as_bytes().to_vec(),
                        })
                        .collect(),
                    padding: 0,
                }
                .written()
            };
            let block = |data: Vec<u8>| resources::Block {
                signature: resources::PHOTOSHOP,
                id: resources::IPTC,
                name: Vec::new(),
                data,
            };
            let section = resources::Section {
                blocks: vec![
                    // ResolutionInfo, which stays.
                    resources::Block {
                        id: 0x03ed,
                        ..block(vec![0; 16])
                    },
                    block(stream(&[(iptc::OBJECT_NAME, "Harbour")])),
                    block(stream(&[(iptc::CITY, "Secretville")])),
                ],
                padding: 0,
            };
            let file = jpeg(
                &[
                    jpeg::resources_segments(&section.written().expect("resources"))
                        .expect("segments"),
                ],
                b"",
            );
            let record = Record::read(&file).expect("a record");
            let edited = edit(
                &record,
                &[(Property::Title, Some(text_value("Lighthouse")))],
            )
            .expect("edited");
            let written = edited.written().expect("written");
            assert!(!holds(&written.bytes, b"Secretville"));
            let again = Record::read(&written.bytes).expect("read again");
            let ids: Vec<u16> = again.resources().map_or_else(Vec::new, |section| {
                section.blocks.iter().map(|block| block.id).collect()
            });
            assert_eq!(ids, [0x03ed, resources::IPTC, resources::IPTC_DIGEST]);
            assert_eq!(again.value(Property::Title), Some(text_value("Lighthouse")));
            // An IPTC block under another signature (`PHUT`) before Photoshop's
            // own is no IIM a reader reads: the one written, Photoshop's, stays the
            // IIM, and the other goes.
            let foreign = resources::Section {
                blocks: vec![
                    resources::Block {
                        signature: *b"PHUT",
                        ..block(stream(&[(iptc::CITY, "Secretville")]))
                    },
                    block(stream(&[(iptc::OBJECT_NAME, "Harbour")])),
                ],
                padding: 0,
            };
            let file = jpeg(
                &[
                    jpeg::resources_segments(&foreign.written().expect("resources"))
                        .expect("segments"),
                ],
                b"",
            );
            let written = edit(
                &Record::read(&file).expect("a record"),
                &[(Property::Title, Some(text_value("Lighthouse")))],
            )
            .expect("edited")
            .written()
            .expect("written");
            assert!(!holds(&written.bytes, b"Secretville"));
            let again = Record::read(&written.bytes).expect("read again");
            assert_eq!(again.value(Property::Title), Some(text_value("Lighthouse")));
            let signatures: Vec<[u8; 4]> = again.resources().map_or_else(Vec::new, |section| {
                section.blocks.iter().map(|block| block.signature).collect()
            });
            assert_eq!(signatures, [resources::PHOTOSHOP, resources::PHOTOSHOP]);
        }

        /// An edit of the properties a person edits most, drawn.
        fn edits() -> impl Strategy<Value = Vec<(Property, Option<Value>)>> {
            let words = "[a-zA-Z0-9][a-zA-Z0-9 \\x{e4}\\x{f6}\\x{fc}\\x{df}]{0,20}[a-zA-Z0-9]";
            let one = prop_oneof![
                words.prop_map(|title| (Property::Title, Some(Value::Text(title)))),
                words.prop_map(|description| (
                    Property::Description,
                    Some(Value::Text(description))
                )),
                proptest::collection::vec(words, 0..4)
                    .prop_map(|words| (Property::Keywords, Some(Value::Texts(words)))),
                (-1_i8..=5).prop_map(|rating| (Property::Rating, Some(Value::Rating(rating)))),
                words.prop_map(|city| (Property::City, Some(Value::Text(city)))),
                prop_oneof![
                    Just(Property::Title),
                    Just(Property::Creator),
                    Just(Property::City)
                ]
                .prop_map(|property| (property, None)),
            ];
            proptest::collection::vec(one, 1..5)
        }

        proptest! {
            #![proptest_config(atomos_testkit::properties::configuration())]

            /// Verifies: REQ-METADATA-2, REQ-METADATA-3. Technique: property.
            /// Oracle: inverse function.
            #[test]
            fn the_inverse_delta_rebuilds_the_file_after_any_edit(changes in edits()) {
                let file = camera();
                let record = Record::read(&file).expect("a record");
                let edited = edit(&record, &changes).expect("edited");
                let written = edited.written().expect("written");
                let rebuilt = written.inverse.applied(&written.bytes).expect("applied");
                prop_assert_eq!(rebuilt, file.clone());
                let kept = [Part::Content, Part::Icc, Part::Application, Part::Comment];
                prop_assert_eq!(regions_of(&written.bytes, &kept), regions_of(&file, &kept));
            }

            /// Verifies: REQ-METADATA-16. Technique: property. Oracle: specification.
            #[test]
            fn every_edit_reads_back_and_touches_its_properties_alone(changes in edits()) {
                let record = Record::read(&camera()).expect("a record");
                let edited = edit(&record, &changes).expect("edited");
                let bytes = edited.written().expect("written").bytes;
                let again = Record::read(&bytes).expect("read again");
                let mut expected = record.values();
                for (property, value) in &changes {
                    expected.retain(|(own, _)| own != property);
                    let value = match value {
                        Some(Value::Texts(texts)) if texts.is_empty() => None,
                        other => other.clone(),
                    };
                    if let Some(value) = value {
                        expected.push((*property, value));
                    }
                }
                expected.sort_by_key(|(property, _)| *property);
                prop_assert_eq!(again.values(), expected);
            }
        }
    }
}
