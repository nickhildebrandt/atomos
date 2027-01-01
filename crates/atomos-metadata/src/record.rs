// SPDX-License-Identifier: Apache-2.0

//! A file's record: its container's regions, the native models of every
//! metadata block that reads, and every block that does not, named
//! ([`Record::unreadable`]) and carried as it is -- never an empty record
//! in its place (decision 0315 point 2). [`Record::written`] writes it
//! back: what no operation changed is kept byte for byte, what one changed
//! is written anew from its model, and the inverse delta rebuilds the file
//! read.
//!
//! The three operations are the only way to change a record's metadata
//! ([`crate::edit`], [`crate::transform`], [`crate::strip`]); this module
//! reads, holds and writes.

use std::collections::BTreeSet;
use std::sync::Arc;

use crate::container::delta::{Delta, Piece};
use crate::container::{self, Format, Item, Layout, Part, Region, Written, jpeg, png};
use crate::exif::{self, Exif};
use crate::iptc::{self, Iim, resources};
use crate::semantic::{Class, Property, THUMBNAIL_RESOURCES, Value};
use crate::tiff::{self, Entry};
use crate::xmp;

/// How many images deep -- a further image's, a thumbnail's, an image's of
/// them -- the images within a file are read: a camera's file holds them one
/// deep, and each depth is a frame of the stack, which a file of nested
/// further images could otherwise drive past it (REQ-METADATA-20).
pub(crate) const DEEPEST_IMAGE: usize = 8;

/// The largest standard XMP packet a JPEG holds before the rest goes into
/// an Extended XMP (XMP Part 3, 1.1.3.1).
pub(crate) const STANDARD_XMP: usize = 65_502;

/// TIFF's tag of an XMP packet (XMP Part 3, 1.1.6).
const TIFF_XMP: u16 = 700;

/// TIFF's tag of an IPTC-IIM stream (TIFF/EP).
const TIFF_IPTC: u16 = 33_723;

/// TIFF's tag of Photoshop's image resources.
const TIFF_RESOURCES: u16 = 34_377;

/// The `xmpNote` property naming an Extended XMP's GUID.
const HAS_EXTENDED: &str = "HasExtendedXMP";

/// Whether Photoshop's resource `block` is one no model reads: neither the
/// IIM nor its digest, nor one that shows the content
/// ([`resources::shows_the_content`]), nor a thumbnail of a JPEG or of raw
/// pixels alone. What it holds cannot be told -- Photoshop's copies of EXIF
/// and XMP, a URL, the document's name in its slices, a thumbnail of
/// another format -- so a strip takes it out, and until then it is named
/// unread.
pub(crate) fn is_unread_resource(block: &resources::Block) -> bool {
    let read = matches!(block.id, resources::IPTC | resources::IPTC_DIGEST)
        || resources::shows_the_content(block)
        || (THUMBNAIL_RESOURCES.contains(&block.id)
            && (resources::thumbnail(&block.data).is_some()
                || resources::is_raw_thumbnail(&block.data)));
    !read
}

/// Whether the thumbnail resource `data` holds a JPEG under the header its
/// frame makes ([`resources::jpeg_thumbnail`]), whose fields then hold no
/// byte of their own; a strip writes every header so.
fn is_written_thumbnail(data: &[u8]) -> bool {
    resources::thumbnail(data)
        .and_then(|image| {
            let (width, height) = jpeg::frame_size(image)?;
            resources::jpeg_thumbnail(image, width, height)
        })
        .is_some_and(|written| written == data)
}

/// The private tags (TIFF 6.0, section 2: numbered above 32767) of an image
/// directory that say how its content is read, kept by a strip: TIFF/EP's
/// colour filter array and sensing method (5.2), the ICC profile (ICC.1,
/// B.4), and DNG's tags from 50706 to 52600 (DNG 1.7, chapter 4) but those of
/// [`DNG_UNREAD`].
const CONTENT_TAGS: [u16; 4] = [33_421, 33_422, 34_675, 37_399];

/// DNG's tags that say nothing of how the content is read but who made it
/// or what it was: the camera's serial number, the maker's private data and
/// its safety, the raw data's unique identifier, the original raw file's name
/// and the original raw file itself (DNG 1.7, chapter 4).
const DNG_UNREAD: [u16; 6] = [50_735, 50_740, 50_741, 50_781, 50_827, 50_828];

/// The DNG tags a strip keeps but [`DNG_UNREAD`].
const DNG_TAGS: std::ops::RangeInclusive<u16> = 50_706..=52_600;

/// Whether `entry`, a value of a directory standing at `standing`
/// ([`Exif::entries`]), is one no model reads: what it holds cannot be
/// told, so a strip takes it out and [`Record::held`] names it until then.
/// Such are an entry of a kind no standard defines in any directory --
/// TIFF 6.0 (section 2) has a reader pass over it, so its count and its
/// four bytes may hold anything -- a maker note in any directory, the
/// maker's own structure, which may hold any class (the capture time and
/// its zone, the serial numbers, the owner's name), and a private tag of
/// an image directory ([`is_unread_tag`]).
pub(crate) fn is_unread(entry: &Entry, standing: exif::Standing) -> bool {
    tiff::unit(entry.kind).is_none()
        || entry.tag == tiff::MAKER_NOTE
        || (standing.is_image() && is_unread_tag(entry.tag, standing == exif::Standing::First))
}

/// Whether `tag`, a value of an image directory -- IFD0 where `first` --
/// is a private tag no model reads. A tag of an image directory's form, of
/// a model (XMP's, IPTC's, Photoshop's) and of the content is read, and in
/// IFD0 a tag of the Exif directory's that TIFF/EP (5.2) places there
/// ([`exif::TIFF_EP`]), read as the Exif directory's; any other tag of
/// another directory's form is not -- the owner placed in IFD0, or the
/// capture time placed in a further page, is no form any property reads
/// there.
fn is_unread_tag(tag: u16, first: bool) -> bool {
    let read = CONTENT_TAGS.contains(&tag)
        || [TIFF_XMP, TIFF_IPTC, TIFF_RESOURCES].contains(&tag)
        || (DNG_TAGS.contains(&tag) && !DNG_UNREAD.contains(&tag))
        || (first && exif::TIFF_EP.contains(&tag))
        || Property::ALL.iter().any(|property| {
            property
                .forms()
                .iter()
                .chain(property.companions())
                .any(|form| match form {
                    crate::semantic::Form::Exif(exif::Ifd::Image, number)
                    | crate::semantic::Form::Windows(number) => *number == tag,
                    _ => false,
                })
        });
    tag > 32_767 && !read
}

atomos_error::error! {
    /// Why a file could not be read into a record, or a record changed or
    /// written.
    #[derive(Debug)]
    pub enum Error {
        /// The container: no JPEG, PNG or TIFF, or broken framing.
        #[error("the file's container")]
        Container(#[source] container::Error),
        /// An EXIF block that cannot be written: a maker note that cannot
        /// keep its place; or a TIFF's own structure that does not read.
        #[error("the file's EXIF")]
        Exif(#[source] exif::Error),
        /// An XMP packet that cannot be split for its container.
        #[error("the file's XMP")]
        Xmp(#[source] xmp::Error),
        /// An IPTC value past its dataset's bounds, or a digest the
        /// cryptography library refuses.
        #[error("the file's IPTC")]
        Iptc(#[source] iptc::Error),
        /// A value of another shape than its property's.
        #[error("the value given is no {0}'s value")]
        Shape(&'static str),
        /// A text given with a character XML 1.0 does not hold -- a C0 control
        /// character but a tab, a line feed and a carriage return, or U+FFFE or
        /// U+FFFF -- which no value read holds: the semantic view reads such a
        /// character as U+FFFD, and an XMP form could not hold it.
        #[error("the {0} given holds a character no XMP packet holds")]
        Character(&'static str),
        /// A property a person does not edit: corrected by a transform, or
        /// stripped.
        #[error("the {0} is not edited, only corrected or stripped")]
        Fixed(&'static str),
        /// No random bytes for a new identifier.
        #[error("no random bytes for a new identifier")]
        Random(#[source] atomos_cryptography::random::Unavailable),
        /// A further image the Multi-Picture index names, at this offset of
        /// the file, that does not read, or lies deeper within further images
        /// than eight images: no strip can take a class out of it.
        #[error("the further image at {0} does not read, so no strip can take a class out of it")]
        Picture(usize),
        /// A TIFF's piece -- a strip, a tile, a thumbnail -- named by the tag of
        /// its offsets, that lies over the file's metadata: copied as it is, it
        /// would carry what a strip takes out.
        #[error("the piece of tag {0:#06x} lies over the file's metadata, so no strip can take it out")]
        Overlaid(u16),
        /// A TIFF's first image, named by the tag of its piece's offsets, that
        /// is a JPEG holding metadata of its own -- a strip or a tile holding
        /// EXIF, XMP, an application segment, or a JPEG of
        /// `JPEGInterchangeFormat` that does not read or whose strip is refused:
        /// a strip cannot leave the image out, nor keep what it holds.
        #[error(
            "the TIFF's first image, piece of tag {0:#06x}, is a JPEG holding metadata of its own, so no strip can take it out"
        )]
        Embedded(u16),
        /// An EXIF block that does not read, whose IFD0 table is cut short
        /// before an orientation: the orientation the file asks for cannot be
        /// told, and a strip, leaving the block out, could turn the picture.
        #[error(
            "the EXIF block does not read and the orientation it asks for cannot be told, so no strip can leave it out"
        )]
        Unoriented,
    }
}

/// What a record holds of some classes ([`Record::held`]): each property's
/// forms, and every carrier no model reads -- which may hold any class.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Held {
    /// Each property of the classes the record holds, with how many forms
    /// of it, in the vocabulary's order.
    pub properties: Vec<(Property, usize)>,
    /// Each part of the file that is kept without being read, with how
    /// many bytes: a block that does not read, a segment, chunk or text no
    /// model reads, a C2PA manifest, Photoshop's resources no model reads, a
    /// maker note, a TIFF's private tags, an EXIF entry of a kind no
    /// standard defines, a piece no model reads -- an uncompressed
    /// thumbnail's strips, a TIFF's strip or tile that is a JPEG holding
    /// metadata -- a thumbnail that does not read, the media after the
    /// picture but its images. An EXIF thumbnail that reads is counted by
    /// what it holds alone, though a strip that would grow it leaves it out
    /// ([`crate::strip`]).
    pub unread: Vec<(Part, usize)>,
}

impl Held {
    /// `other`, a further image's or a thumbnail's, counted in.
    fn add(&mut self, other: Self) {
        for (property, count) in other.properties {
            match self
                .properties
                .iter_mut()
                .find(|(held, _)| *held == property)
            {
                Some((_, counted)) => *counted += count,
                None => self.properties.push((property, count)),
            }
        }
        self.unread.extend(other.unread);
    }

    /// Whether it holds nothing: no form of the classes, and no carrier
    /// that could hold one.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.properties.is_empty() && self.unread.is_empty()
    }
}

/// The media appended after a JPEG's picture, written anew: the bytes after
/// its end, and where in them each further image its Multi-Picture index
/// names now lies, in the index's order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Appended {
    /// The bytes after the picture.
    pub(crate) trailer: Vec<u8>,
    /// Each further image's place in them.
    pub(crate) pictures: Vec<std::ops::Range<usize>>,
}

/// A metadata block that does not read, carried as it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unreadable {
    /// What it is.
    pub part: Part,
    /// Its size in bytes.
    pub length: usize,
    /// Why it does not read.
    pub reason: String,
}

/// A model an operation changed, which [`Record::written`] writes anew.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum Model {
    /// The EXIF block.
    Exif,
    /// The XMP packet.
    Xmp,
    /// The IIM stream.
    Iim,
    /// Photoshop's resources.
    Resources,
}

/// A PNG text chunk that reads: its region, keyword and text, or none
/// where an operation took it out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TextChunk {
    /// Its region's place among the layout's.
    pub(crate) region: usize,
    /// Its keyword.
    pub(crate) keyword: String,
    /// Its text; none once taken out.
    pub(crate) text: Option<String>,
    /// Whether an operation changed it.
    pub(crate) changed: bool,
}

/// A file's record.
#[derive(Debug, Clone)]
pub struct Record {
    /// The file's format.
    pub(crate) format: Format,
    /// The file's bytes, shared by the copies an operation works on.
    pub(crate) source: Arc<[u8]>,
    /// The file's regions.
    pub(crate) layout: Layout,
    /// The EXIF block's model.
    pub(crate) exif: Option<Exif>,
    /// The XMP packet's model, an Extended XMP joined in.
    pub(crate) xmp: Option<xmp::Packet>,
    /// Whether an Extended XMP was joined into it.
    pub(crate) extension_read: bool,
    /// Photoshop's resources.
    pub(crate) resources: Option<resources::Section>,
    /// The IIM stream's model.
    pub(crate) iim: Option<Iim>,
    /// Whether IIM is read before XMP (MWG 2.0, 4.1.2).
    pub(crate) iim_preferred: bool,
    /// A PNG's text chunks that read.
    pub(crate) texts: Vec<TextChunk>,
    /// The blocks that do not read.
    pub(crate) unreadable: Vec<Unreadable>,
    /// The regions of the blocks that do not read.
    pub(crate) unreadable_regions: BTreeSet<usize>,
    /// Whether a strip left the blocks that do not read out.
    pub(crate) unreadable_left_out: bool,
    /// What IFD0's table alone tells of the orientation, where the EXIF
    /// block does not read (norms-r25-1).
    pub(crate) orientation_alone: Option<tiff::Alone>,
    /// What the operations changed.
    pub(crate) changed: BTreeSet<Model>,
    /// The parts the operations left out.
    pub(crate) left_out: BTreeSet<Part>,
    /// Segments or chunks a transform carried over from the file it
    /// corrected, written where a block the file did not have goes.
    pub(crate) carried: Vec<Vec<u8>>,
    /// The media after a JPEG's picture, where an operation wrote them
    /// anew: a strip's, its further images stripped; a transform's, carried.
    pub(crate) appended: Option<Appended>,
    /// The forms the record a transform was given held that the record it
    /// made does not.
    pub(crate) not_carried: Vec<crate::semantic::Form>,
}

/// The refusal of the EXIF block of `exif`, too large for its segment: the maker
/// note named (REQ-METADATA-8) where it is its pinned place that leaves
/// no room -- the block laid with the note free to move would fit --
/// and the size otherwise.
fn too_large(exif: &Exif, error: container::Error) -> Error {
    let mut free = exif.clone();
    let pinned = free
        .directory_mut(exif::Ifd::Photo)
        .and_then(|directory| directory.entry_mut(tiff::MAKER_NOTE))
        .and_then(|note| note.place.take())
        .is_some();
    let fits = || {
        free.written()
            .is_ok_and(|written| jpeg::exif_segment(&written.bytes).is_ok())
    };
    if pinned && fits() {
        Error::Exif(exif::Error::Structure(tiff::Error::Unplaceable(
            tiff::MAKER_NOTE,
        )))
    } else {
        Error::Container(error)
    }
}

/// Whether a PNG text of `keyword` is a form of a property: read, and
/// taken out by a strip of its class. A text of any other keyword is no
/// model's: a strip takes it out, and until then it is named unread.
pub(crate) fn is_text_form(keyword: &str) -> bool {
    Property::ALL.iter().any(|property| {
        property
            .forms()
            .iter()
            .any(|form| matches!(form, crate::semantic::Form::Text(word) if *word == keyword))
    })
}

impl Record {
    /// The record of `input`.
    ///
    /// # Errors
    ///
    /// [`Error::Container`] for a file that is no JPEG, PNG or TIFF, or
    /// whose framing is broken: its metadata is then not reached at all. A
    /// metadata block that does not read is no error: it is named
    /// ([`Record::unreadable`]).
    pub fn read(input: &[u8]) -> Result<Self, Error> {
        let layout = Layout::read(input).map_err(Error::Container)?;
        let mut record = Self {
            format: layout.format,
            source: Arc::from(input),
            layout,
            exif: None,
            xmp: None,
            extension_read: false,
            resources: None,
            iim: None,
            iim_preferred: false,
            texts: Vec::new(),
            unreadable: Vec::new(),
            unreadable_regions: BTreeSet::new(),
            unreadable_left_out: false,
            orientation_alone: None,
            changed: BTreeSet::new(),
            left_out: BTreeSet::new(),
            carried: Vec::new(),
            appended: None,
            not_carried: Vec::new(),
        };
        match record.format {
            Format::Jpeg => record.read_jpeg(),
            Format::Png => record.read_png(),
            Format::Tiff => record.read_tiff()?,
        }
        // IIM is read before XMP where a program that knows no XMP changed
        // it since the digest was written, or where no digest says it was
        // written with the XMP (MWG 2.0, 4.1.2).
        record.iim_preferred = true;
        if let Some(section) = record.resources.clone() {
            if let Some(stream) = section.iim() {
                match iptc::read(stream) {
                    Ok(iim) => record.iim = Some(iim),
                    Err(error) => record.unread(Part::Resources, stream.len(), &error, None),
                }
            }
            record.iim_preferred = !matches!(section.digest_matches(), Ok(Some(true)));
        }
        Ok(record)
    }

    /// An EXIF block of the orientation `value` alone, written where the
    /// first EXIF block, which does not read, stood: its region is no longer
    /// one of a block that does not read (norms-r25-1).
    pub(crate) fn oriented_alone(&mut self, value: u16) {
        let mut exif = Exif::empty(tiff::Order::Little);
        exif.set_short(exif::Ifd::Image, crate::semantic::ORIENTATION, value);
        self.exif = Some(exif);
        self.changed.insert(Model::Exif);
        let first = self.unreadable_regions.iter().copied().find(|index| {
            self.layout
                .regions
                .get(*index)
                .is_some_and(|region| region.part == Part::Exif)
        });
        if let Some(first) = first {
            self.unreadable_regions.remove(&first);
        }
    }

    /// `error` named for a block of `part` and `length` bytes, its region
    /// at `region` where it has one.
    fn unread(
        &mut self,
        part: Part,
        length: usize,
        error: &dyn std::error::Error,
        region: Option<usize>,
    ) {
        self.unreadable.push(Unreadable {
            part,
            length,
            reason: atomos_error::said(error),
        });
        self.unreadable_regions.extend(region);
    }

    /// Whether the block of `part` and `length` bytes at the region `index`
    /// is a further one after the one read, which readers do not read: it
    /// is then named, and carried as a block that does not read.
    fn further(&mut self, part: Part, length: usize, index: usize) -> bool {
        let read = match part {
            Part::Exif => self.exif.is_some(),
            _ => self.xmp.is_some(),
        };
        if read {
            self.unreadable.push(Unreadable {
                part,
                length,
                reason: format!("a further {} block, which readers do not read", part.word()),
            });
            self.unreadable_regions.insert(index);
        }
        read
    }

    /// The JPEG's blocks read.
    fn read_jpeg(&mut self) {
        let regions: Vec<(usize, Region)> =
            self.layout.regions.iter().cloned().enumerate().collect();
        let source = self.source.clone();
        let payload = |region: &Region| jpeg::payload(&source, region);
        let mut resources = Vec::new();
        let mut extensions = Vec::new();
        let mut icc = Vec::new();
        for (index, region) in &regions {
            let payload = payload(region);
            match region.part {
                Part::Exif | Part::Xmp if self.further(region.part, payload.len(), *index) => {}
                Part::Exif => match Exif::read(&payload[jpeg::EXIF.len()..]) {
                    Ok(exif) => self.exif = Some(exif),
                    Err(error) => {
                        self.orientation_alone =
                            Some(tiff::orientation_alone(&payload[jpeg::EXIF.len()..]));
                        self.unread(Part::Exif, payload.len(), &error, Some(*index));
                    }
                },
                Part::Xmp => match xmp::read(&payload[jpeg::XMP.len()..]) {
                    Ok(packet) => self.xmp = Some(packet),
                    Err(error) => self.unread(Part::Xmp, payload.len(), &error, Some(*index)),
                },
                Part::ExtendedXmp => extensions.push((*index, payload)),
                Part::Resources => resources.push((*index, &payload[jpeg::RESOURCES.len()..])),
                Part::Icc => icc.push(payload),
                _ => {}
            }
        }
        self.join_extension(&extensions);
        if !icc.is_empty() && jpeg::icc(&icc).is_none() {
            let length = icc.iter().map(|payload| payload.len()).sum();
            self.unreadable.push(Unreadable {
                part: Part::Icc,
                length,
                reason: "the ICC profile's chunks are not numbered 1 to their count, each once"
                    .to_owned(),
            });
        }
        if !resources.is_empty() {
            let joined: Vec<u8> = resources
                .iter()
                .flat_map(|(_, piece)| piece.iter().copied())
                .collect();
            match resources::read(&joined) {
                Ok(section) => self.resources = Some(section),
                Err(error) => {
                    for (index, _) in &resources {
                        self.unreadable_regions.insert(*index);
                    }
                    self.unread(Part::Resources, joined.len(), &error, None);
                }
            }
        }
    }

    /// The Extended XMP whose GUID the standard packet names, joined into
    /// it where its pieces and its MD5 agree; named otherwise.
    fn join_extension(&mut self, extensions: &[(usize, &[u8])]) {
        if extensions.is_empty() {
            return;
        }
        let length = extensions.iter().map(|(_, payload)| payload.len()).sum();
        let guid = self
            .xmp
            .as_ref()
            .and_then(|packet| packet.text(xmp::XMP_NOTE, HAS_EXTENDED))
            .map(str::to_owned);
        let payloads: Vec<&[u8]> = extensions.iter().map(|(_, payload)| *payload).collect();
        let joined = guid.as_ref().and_then(|guid| {
            let bytes = jpeg::extended_xmp(guid.as_bytes(), &payloads)?;
            let standard = self.xmp.clone()?;
            Some(xmp::joined(standard, &bytes, guid))
        });
        match joined {
            Some(Ok(packet)) => {
                self.xmp = Some(packet);
                self.extension_read = true;
                // Segments under another GUID are no part of the extension
                // read: blocks no reader reads, named and carried.
                let identifier = jpeg::EXTENDED_XMP.len();
                for (index, payload) in extensions {
                    let named = guid.as_ref().is_some_and(|guid| {
                        payload.get(identifier..identifier + 32) == Some(guid.as_bytes())
                    });
                    if !named {
                        self.unreadable.push(Unreadable {
                            part: Part::ExtendedXmp,
                            length: payload.len(),
                            reason: "an Extended XMP under another GUID than the one the standard packet names"
                                .to_owned(),
                        });
                        self.unreadable_regions.insert(*index);
                    }
                }
                return;
            }
            Some(Err(error)) => self.unread(Part::ExtendedXmp, length, &error, None),
            None => self.unreadable.push(Unreadable {
                part: Part::ExtendedXmp,
                length,
                reason: "no Extended XMP whole under the GUID the standard packet names".to_owned(),
            }),
        }
        self.unreadable_regions
            .extend(extensions.iter().map(|(index, _)| *index));
    }

    /// The PNG's blocks read.
    fn read_png(&mut self) {
        let regions: Vec<(usize, Region)> =
            self.layout.regions.iter().cloned().enumerate().collect();
        for (index, region) in regions {
            let bytes = &self.source[region.range.clone()];
            let kind: [u8; 4] = bytes
                .get(4..8)
                .and_then(|kind| kind.try_into().ok())
                .unwrap_or_default();
            let data = png::data(&self.source, &region).to_vec();
            match region.part {
                Part::Exif | Part::Xmp if self.further(region.part, data.len(), index) => {}
                Part::Exif => match Exif::read(&data) {
                    Ok(exif) => self.exif = Some(exif),
                    Err(error) => {
                        self.orientation_alone = Some(tiff::orientation_alone(&data));
                        self.unread(Part::Exif, data.len(), &error, Some(index));
                    }
                },
                Part::Xmp => match png::xmp(&data).map(xmp::read) {
                    Some(Ok(packet)) => self.xmp = Some(packet),
                    Some(Err(error)) => self.unread(Part::Xmp, data.len(), &error, Some(index)),
                    None => {
                        self.unreadable.push(Unreadable {
                            part: Part::Xmp,
                            length: data.len(),
                            reason: "the XMP packet is compressed, which XMP Part 3 does not allow"
                                .to_owned(),
                        });
                        self.unreadable_regions.insert(index);
                    }
                },
                Part::Text => {
                    if let Some((keyword, text)) = png::text(kind, &data) {
                        self.texts.push(TextChunk {
                            region: index,
                            keyword,
                            text: Some(text),
                            changed: false,
                        });
                    } else {
                        self.unreadable.push(Unreadable {
                            part: Part::Text,
                            length: data.len(),
                            reason: "the text is compressed, and carried as it is".to_owned(),
                        });
                        self.unreadable_regions.insert(index);
                    }
                }
                _ => {}
            }
        }
    }

    /// The TIFF's blocks read: its own structure is its EXIF, and the XMP,
    /// IPTC and Photoshop's resources are values of its IFD0.
    ///
    /// # Errors
    ///
    /// [`Error::Exif`] for a structure that does not read, which the
    /// layout, reading the same structure, has refused already.
    fn read_tiff(&mut self) -> Result<(), Error> {
        let exif = Exif::read(&self.source).map_err(Error::Exif)?;
        let value = |tag: u16| {
            exif.entry(exif::Ifd::Image, tag)
                .map(|entry| entry.value.clone())
        };
        let packet = value(TIFF_XMP);
        let stream = value(TIFF_IPTC);
        let section = value(TIFF_RESOURCES);
        self.exif = Some(exif);
        if let Some(packet) = packet {
            match xmp::read(&packet) {
                Ok(read) => self.xmp = Some(read),
                Err(error) => self.unread(Part::Xmp, packet.len(), &error, None),
            }
        }
        if let Some(section) = section {
            match resources::read(&section) {
                Ok(read) => self.resources = Some(read),
                Err(error) => self.unread(Part::Resources, section.len(), &error, None),
            }
        }
        if let Some(stream) = stream {
            match iptc::read(&stream) {
                Ok(iim) => self.iim = Some(iim),
                Err(error) => self.unread(Part::Resources, stream.len(), &error, None),
            }
        }
        Ok(())
    }

    /// The file's format.
    #[must_use]
    pub fn format(&self) -> Format {
        self.format
    }

    /// The file's regions.
    #[must_use]
    pub fn layout(&self) -> &Layout {
        &self.layout
    }

    /// The EXIF block's model, where the file has one that reads.
    #[must_use]
    pub fn exif(&self) -> Option<&Exif> {
        self.exif.as_ref()
    }

    /// The XMP packet's model, its Extended XMP joined in, where the file
    /// has one that reads.
    #[must_use]
    pub fn xmp(&self) -> Option<&xmp::Packet> {
        self.xmp.as_ref()
    }

    /// The IPTC-IIM stream's model, where the file has one that reads.
    #[must_use]
    pub fn iim(&self) -> Option<&Iim> {
        self.iim.as_ref()
    }

    /// Photoshop's resources, where the file has them and they read.
    #[must_use]
    pub fn resources(&self) -> Option<&resources::Section> {
        self.resources.as_ref()
    }

    /// What the transform that made this record left out of the record it
    /// was given: each form that record held which this one does not --
    /// what the change made untrue (a thumbnail, the media after the
    /// picture), and what the content's format cannot hold (IIM, a JPEG's
    /// comment, an ICC profile in a PNG). Empty for a record read or edited.
    #[must_use]
    pub fn not_carried(&self) -> &[crate::semantic::Form] {
        &self.not_carried
    }

    /// The blocks that do not read, each named: carried byte for byte by
    /// every write but a strip's, which leaves them out, since what they
    /// hold cannot be told -- all but an ICC profile, which shows the
    /// content and which a strip keeps whether it reads or not.
    #[must_use]
    pub fn unreadable(&self) -> &[Unreadable] {
        &self.unreadable
    }

    /// The orientation the file asks for (decision 0233): the first of IFD0's
    /// orientation entries that is one SHORT of 1 to 8 -- read from IFD0's
    /// table alone where the EXIF block does not read, so that a broken entry
    /// beside it does not turn the picture (norms-r25-1) -- else XMP's
    /// `tiff:Orientation` where it is 1 to 8; upright where neither names a
    /// valid one.
    #[must_use]
    pub fn orientation(&self) -> crate::Orientation {
        let exif = self.exif.as_ref().and_then(|exif| {
            let order = exif.order();
            exif.structure()
                .chain
                .first()?
                .entries
                .iter()
                .filter(|entry| {
                    entry.tag == crate::semantic::ORIENTATION && entry.kind == 3 && entry.count == 1
                })
                .find_map(|entry| {
                    let bytes = entry.value.get(..2)?.try_into().ok()?;
                    crate::Orientation::of_exif(order.short(bytes))
                })
        });
        let exif = exif.or_else(|| match self.orientation_alone {
            Some(tiff::Alone::Told(value)) => crate::Orientation::of_exif(value),
            _ => None,
        });
        exif.or_else(|| {
            self.xmp
                .as_ref()?
                .text(xmp::TIFF, "Orientation")?
                .trim()
                .parse()
                .ok()
                .and_then(crate::Orientation::of_exif)
        })
        .unwrap_or_default()
    }

    /// Every property the file holds, with its value, in the vocabulary's
    /// order.
    #[must_use]
    pub fn values(&self) -> Vec<(Property, Value)> {
        Property::ALL
            .iter()
            .filter_map(|property| Some((*property, self.value(*property)?)))
            .collect()
    }

    /// What the file holds of `classes`: each property of them with how
    /// many forms of it there are -- what a strip of those classes takes
    /// out -- the further images' after the picture and the thumbnails'
    /// own counted in; and every carrier kept without being read, which may
    /// hold any class, so that a file is never said to hold nothing of a
    /// class over bytes nobody read.
    /// Images within images deeper than eight are named among
    /// the carriers kept unread, as a strip refuses them.
    #[must_use]
    pub fn held(&self, classes: &[Class]) -> Held {
        self.held_at(classes, 0)
    }

    /// [`Record::held`] of an image `depth` images deep.
    fn held_at(&self, classes: &[Class], depth: usize) -> Held {
        let mut held = self.held_here(classes, depth);
        for (part, thumbnail) in self.thumbnails() {
            match Self::read(&thumbnail) {
                // A thumbnail's own thumbnails go with a strip of it, of
                // whatever class (`strip`): what it holds is counted, not
                // what they do.
                Ok(image) if depth < DEEPEST_IMAGE => {
                    held.add(image.held_here(classes, depth + 1));
                }
                _ => held.unread.push((part, thumbnail.len())),
            }
        }
        held.properties
            .sort_by_key(|(property, _)| Property::ALL.iter().position(|each| each == property));
        held
    }

    /// The thumbnails' bytes, each with the part it is in: EXIF's JPEG of
    /// IFD1 -- a TIFF's IFD1 is its next page -- a TIFF's image JPEGs
    /// ([`Exif::image_jpegs`]), the JPEGs of Photoshop's thumbnail
    /// resources, and the images of XMP's `xmp:Thumbnails`, the text of one
    /// that does not decode as it is.
    pub(crate) fn thumbnails(&self) -> Vec<(Part, Vec<u8>)> {
        let mut found = Vec::new();
        let tiff = self.format == Format::Tiff;
        if let Some(exif) = &self.exif {
            if tiff {
                found.extend(
                    exif.image_jpegs()
                        .into_iter()
                        .map(|jpeg| (Part::Directories, jpeg.to_vec())),
                );
            } else {
                found.extend(
                    exif.thumbnail()
                        .map(|thumbnail| (Part::Exif, thumbnail.to_vec())),
                );
            }
        }
        if let Some(section) = &self.resources {
            found.extend(
                section
                    .blocks
                    .iter()
                    .filter(|block| THUMBNAIL_RESOURCES.contains(&block.id))
                    .filter_map(|block| resources::thumbnail(&block.data))
                    .map(|thumbnail| (Part::Resources, thumbnail.to_vec())),
            );
        }
        if let Some(packet) = &self.xmp {
            found.extend(packet.thumbnails().into_iter().map(|image| {
                let bytes = match image {
                    xmp::Thumbnail::Decoded(bytes) => bytes,
                    xmp::Thumbnail::Undecoded(text) => text.as_bytes().to_vec(),
                };
                (Part::Xmp, bytes)
            }));
        }
        found
    }

    /// What [`Record::held`] says of the file, but its thumbnails'.
    fn held_here(&self, classes: &[Class], depth: usize) -> Held {
        let properties: Vec<(Property, usize)> = Property::ALL
            .iter()
            .filter(|property| classes.contains(&property.class()))
            .filter_map(|property| {
                let count = property
                    .forms()
                    .iter()
                    .chain(property.companions())
                    .filter(|form| self.holds(**form))
                    .count();
                (count > 0).then_some((*property, count))
            })
            .collect();
        let unread = self.kept_unread();
        let mut held = Held { properties, unread };
        let (pictures, rest) = self.appended_media();
        for picture in pictures {
            match Self::read(&picture) {
                Ok(image) if depth < DEEPEST_IMAGE => held.add(image.held_at(classes, depth + 1)),
                _ => held.unread.push((Part::Trailer, picture.len())),
            }
        }
        if rest.iter().any(|byte| *byte != 0) {
            held.unread.push((Part::Trailer, rest.len()));
        }
        held
    }

    /// The carriers the file keeps without reading them, but the media
    /// after the picture: each with its part and size.
    fn kept_unread(&self) -> Vec<(Part, usize)> {
        let mut unread = Vec::new();
        if !self.unreadable_left_out {
            unread.extend(
                self.unreadable
                    .iter()
                    .map(|block| (block.part, block.length)),
            );
        }
        for (index, region) in self.layout.regions.iter().enumerate() {
            if matches!(
                region.part,
                Part::Application | Part::Ancillary | Part::Provenance
            ) && self.kept(index, region)
            {
                unread.push((region.part, region.range.len()));
            }
        }
        for text in &self.texts {
            if let Some(content) = &text.text
                && !is_text_form(&text.keyword)
            {
                unread.push((Part::Text, text.keyword.len() + content.len()));
            }
        }
        if let Some(section) = &self.resources {
            // The first IIM and digest of Photoshop's signature are the ones
            // read -- the IIM named among the blocks that do not read where
            // it does not -- and a digest says something only of an IIM
            // read. A further one, or one of another signature, no reader
            // reads; nor a resource's name.
            let mut first = [true, true];
            for block in &section.blocks {
                let unread_block = match block.id {
                    resources::IPTC | resources::IPTC_DIGEST => {
                        let place = usize::from(block.id == resources::IPTC_DIGEST);
                        let read = block.signature == resources::PHOTOSHOP
                            && std::mem::replace(&mut first[place], false);
                        !read || (place == 1 && self.iim.is_none())
                    }
                    _ => is_unread_resource(block),
                };
                if unread_block {
                    unread.push((Part::Resources, block.data.len()));
                }
                // A thumbnail's header but the one its JPEG's frame makes
                // may hold anything in its fields.
                if let Some(image) = THUMBNAIL_RESOURCES
                    .contains(&block.id)
                    .then(|| resources::thumbnail(&block.data))
                    .flatten()
                    && !is_written_thumbnail(&block.data)
                {
                    unread.push((Part::Resources, block.data.len() - image.len()));
                }
                if !block.name.is_empty() {
                    unread.push((Part::Resources, block.name.len()));
                }
            }
        }
        if let Some(exif) = &self.exif {
            let part = if self.format == Format::Tiff {
                Part::Directories
            } else {
                Part::Exif
            };
            let tiff = self.format == Format::Tiff;
            unread.extend(exif.unplaced(tiff).into_iter().map(|bytes| (part, bytes)));
            unread.extend(
                exif.unread_pieces(tiff)
                    .into_iter()
                    .map(|bytes| (part, bytes)),
            );
            for (standing, entry) in exif.entries(tiff) {
                if is_unread(entry, standing) {
                    unread.push((part, entry.value.len()));
                }
            }
        }
        unread
    }

    /// The media after the picture: each further image a JPEG's
    /// Multi-Picture index names, and the bytes after the picture that are
    /// none of them -- a Motion Photo's video, padding.
    pub(crate) fn appended_media(&self) -> (Vec<Vec<u8>>, Vec<u8>) {
        if let Some(appended) = &self.appended {
            let mut rest = Vec::new();
            let mut at = 0;
            let mut pictures = Vec::new();
            for place in &appended.pictures {
                rest.extend_from_slice(appended.trailer.get(at..place.start).unwrap_or_default());
                pictures.push(
                    appended
                        .trailer
                        .get(place.clone())
                        .unwrap_or_default()
                        .to_vec(),
                );
                at = at.max(place.end);
            }
            rest.extend_from_slice(appended.trailer.get(at..).unwrap_or_default());
            return (pictures, rest);
        }
        let Some(trailer) = self
            .layout
            .regions
            .iter()
            .enumerate()
            .find(|(index, region)| region.part == Part::Trailer && self.kept(*index, region))
            .map(|(_, region)| region.range.clone())
        else {
            return (Vec::new(), Vec::new());
        };
        let places = self.further_pictures().unwrap_or_default();
        let mut rest = Vec::new();
        let mut at = trailer.start;
        let mut pictures = Vec::new();
        for place in places {
            if place.start >= trailer.start && place.end <= trailer.end && place.start >= at {
                rest.extend_from_slice(&self.source[at..place.start]);
                pictures.push(self.source[place.clone()].to_vec());
                at = place.end;
            }
        }
        rest.extend_from_slice(&self.source[at..trailer.end]);
        (pictures, rest)
    }

    /// Where the further images a JPEG's Multi-Picture index names lie in
    /// the file read, where it has an index that reads.
    pub(crate) fn further_pictures(&self) -> Option<Vec<std::ops::Range<usize>>> {
        if self.format != Format::Jpeg {
            return None;
        }
        let index = self.layout.all(Part::MultiPicture).next()?;
        jpeg::further_pictures(&self.source, index.range.clone())
    }

    /// The record written: every region no operation changed kept byte for
    /// byte, every block one changed written anew from its model, and the
    /// inverse delta that rebuilds the file read.
    ///
    /// # Errors
    ///
    /// [`Error::Exif`] for a maker note that cannot keep its place,
    /// [`Error::Xmp`] for a packet that cannot be split,
    /// [`Error::Container`] for a block too large for its framing or a
    /// Multi-Picture image the writer cannot find again, [`Error::Iptc`]
    /// for resources that cannot be written.
    pub fn written(&self) -> Result<Written, Error> {
        match self.format {
            Format::Jpeg => self.written_jpeg(),
            Format::Png => self.written_png(),
            Format::Tiff => self.written_tiff(),
        }
    }

    /// Whether the region at `index` is written as it is.
    fn kept(&self, index: usize, region: &Region) -> bool {
        !self.left_out.contains(&region.part)
            && (!self.unreadable_left_out || !self.unreadable_regions.contains(&index))
    }

    /// The EXIF block's bytes, where the record holds one with anything in
    /// it.
    fn exif_bytes(&self) -> Result<Option<Vec<u8>>, Error> {
        match &self.exif {
            Some(exif) if !exif.is_empty() => Ok(Some(exif.written().map_err(Error::Exif)?.bytes)),
            _ => Ok(None),
        }
    }

    /// Photoshop's resources' bytes, where the record holds any.
    fn resources_bytes(&self) -> Result<Option<Vec<u8>>, Error> {
        match &self.resources {
            Some(section) if !section.blocks.is_empty() => {
                Ok(Some(section.written().map_err(Error::Iptc)?))
            }
            _ => Ok(None),
        }
    }

    /// The segments of the blocks a JPEG did not have, written where such
    /// a block goes, and what a transform carried over.
    fn new_blocks(&self, blocks: [(Part, &Option<Vec<u8>>); 3]) -> Vec<u8> {
        let mut bytes = Vec::new();
        for (part, segments) in blocks {
            if self.layout.all(part).next().is_none()
                && let Some(segments) = segments
            {
                bytes.extend_from_slice(segments);
            }
        }
        for carried in &self.carried {
            bytes.extend_from_slice(carried);
        }
        bytes
    }

    /// The JPEG written.
    fn written_jpeg(&self) -> Result<Written, Error> {
        let exif_segment = if self.changed.contains(&Model::Exif) {
            Some(match (&self.exif, self.exif_bytes()?) {
                (Some(exif), Some(bytes)) => {
                    jpeg::exif_segment(&bytes).map_err(|error| too_large(exif, error))?
                }
                _ => Vec::new(),
            })
        } else {
            None
        };
        let xmp_segments = if self.changed.contains(&Model::Xmp) {
            Some(match &self.xmp {
                Some(packet) if !packet.properties.is_empty() => {
                    // An extension the file keeps unread stays named.
                    let carried = (!self.extension_read
                        && !self.unreadable_left_out
                        && self.layout.all(Part::ExtendedXmp).next().is_some())
                    .then(|| packet.text(xmp::XMP_NOTE, HAS_EXTENDED))
                    .flatten();
                    let split = xmp::split(packet, STANDARD_XMP, carried).map_err(Error::Xmp)?;
                    let mut framed =
                        jpeg::xmp_segment(&split.standard).map_err(Error::Container)?;
                    if let Some(extension) = split.extension {
                        framed.extend(
                            jpeg::extended_xmp_segments(
                                extension.guid.as_bytes(),
                                &extension.bytes,
                            )
                            .map_err(Error::Container)?,
                        );
                    }
                    framed
                }
                _ => Vec::new(),
            })
        } else {
            None
        };
        let resources_segments = if self.changed.contains(&Model::Resources) {
            Some(match self.resources_bytes()? {
                Some(bytes) => jpeg::resources_segments(&bytes).map_err(Error::Container)?,
                None => Vec::new(),
            })
        } else {
            None
        };
        let new_blocks = self.new_blocks([
            (Part::Exif, &exif_segment),
            (Part::Xmp, &xmp_segments),
            (Part::Resources, &resources_segments),
        ]);
        let mut pending = (!new_blocks.is_empty()).then_some(new_blocks);
        let mut items = Vec::new();
        let mut written_parts = BTreeSet::new();
        for (index, region) in self.layout.regions.iter().enumerate() {
            // Where a block the file did not have goes: after the start, the
            // application segments before the frame (JFIF's, Adobe's) and
            // EXIF.
            if !matches!(region.part, Part::Framing | Part::Application | Part::Exif)
                && let Some(blocks) = pending.take()
            {
                items.push(Item::Written(blocks));
            }
            let replacement = match region.part {
                Part::Exif => exif_segment.as_ref(),
                Part::Xmp => xmp_segments.as_ref(),
                Part::ExtendedXmp if self.changed.contains(&Model::Xmp) && self.extension_read => {
                    Some(&Vec::new())
                }
                Part::Resources => resources_segments.as_ref(),
                _ => None,
            };
            if region.part == Part::Trailer
                && let Some(appended) = &self.appended
            {
                items.push(Item::Written(appended.trailer.clone()));
                continue;
            }
            match replacement {
                Some(segments)
                    if !self.unreadable_regions.contains(&index)
                        && written_parts.insert(region.part) =>
                {
                    // A block is written once, at its first region.
                    items.push(Item::Written(segments.clone()));
                }
                // The further segments of a block written once are gone
                // with it; a second EXIF or XMP block, and an extension
                // under another GUID, which no reader reads, stay.
                Some(_)
                    if matches!(region.part, Part::ExtendedXmp | Part::Resources)
                        && !self.unreadable_regions.contains(&index) => {}
                _ if self.kept(index, region) => items.push(Item::Kept(region.range.clone())),
                _ => {}
            }
        }
        // A JPEG read always has a scan, so the blocks are placed by now.
        items.extend(pending.map(Item::Written));
        if let Some(appended) = &self.appended {
            if self.layout.all(Part::Trailer).next().is_none() {
                items.push(Item::Written(appended.trailer.clone()));
            }
            let written = container::write(&self.source, &items).map_err(Error::Container)?;
            return self.with_pictures_placed(items, written, appended);
        }
        let written = container::write(&self.source, &items).map_err(Error::Container)?;
        self.with_pictures_moved(items, written)
    }

    /// `written`, made of `items`, the media after its picture written anew
    /// as `appended` says, with its Multi-Picture Format index written anew
    /// for where its images now lie: the first everything before the
    /// trailer, each further one where `appended` places it.
    fn with_pictures_placed(
        &self,
        mut items: Vec<Item>,
        written: Written,
        appended: &Appended,
    ) -> Result<Written, Error> {
        let regions = jpeg::regions(&written.bytes).map_err(Error::Container)?;
        let Some(index) = regions
            .iter()
            .find(|region| region.part == Part::MultiPicture)
            .map(|region| region.range.clone())
        else {
            return Ok(written);
        };
        let trailer = written.bytes.len() - appended.trailer.len();
        let mut bytes = written.bytes;
        jpeg::placed_pictures(&mut bytes, index.clone(), trailer, &appended.pictures)
            .map_err(Error::Container)?;
        let patched = bytes[index.clone()].to_vec();
        // An index kept from the file read is written instead, so that the
        // inverse delta copies no byte the index no longer holds.
        let kept = self
            .layout
            .all(Part::MultiPicture)
            .next()
            .and_then(|region| {
                items
                    .iter()
                    .position(|item| *item == Item::Kept(region.range.clone()))
            });
        match kept {
            Some(item) => {
                items[item] = Item::Written(patched);
                container::write(&self.source, &items).map_err(Error::Container)
            }
            None => Ok(Written {
                bytes,
                inverse: written.inverse,
            }),
        }
    }

    /// `written`, made of `items`, with its Multi-Picture Format index's
    /// offsets written anew for where its images now are.
    fn with_pictures_moved(
        &self,
        mut items: Vec<Item>,
        written: Written,
    ) -> Result<Written, Error> {
        let Some(region) = self.layout.all(Part::MultiPicture).next() else {
            return Ok(written);
        };
        let range = region.range.clone();
        let Some(item) = items
            .iter()
            .position(|item| *item == Item::Kept(range.clone()))
        else {
            return Ok(written);
        };
        let moved = |at: usize| place_of(&written.inverse, at);
        let start =
            moved(range.start).ok_or(Error::Container(container::Error::Picture(range.start)))?;
        let mut bytes = written.bytes.clone();
        // The first image is the file up to its trailer, where it has one.
        let first = self
            .layout
            .all(Part::Trailer)
            .next()
            .map_or(self.source.len(), |trailer| trailer.range.start);
        jpeg::moved_pictures(
            &mut bytes,
            start..start + range.len(),
            range.start,
            first,
            moved,
        )
        .map_err(Error::Container)?;
        let patched = bytes[start..start + range.len()].to_vec();
        if patched.as_slice() == &self.source[range] {
            return Ok(written);
        }
        items[item] = Item::Written(patched);
        container::write(&self.source, &items).map_err(Error::Container)
    }

    /// The PNG written.
    fn written_png(&self) -> Result<Written, Error> {
        let exif_chunk = if self.changed.contains(&Model::Exif) {
            Some(match self.exif_bytes()? {
                Some(bytes) => png::exif_chunk(&bytes).map_err(Error::Container)?,
                None => Vec::new(),
            })
        } else {
            None
        };
        let xmp_chunk = if self.changed.contains(&Model::Xmp) {
            Some(match &self.xmp {
                Some(packet) if !packet.properties.is_empty() => {
                    png::xmp_chunk(&packet.written()).map_err(Error::Container)?
                }
                _ => Vec::new(),
            })
        } else {
            None
        };
        let new_blocks = self.new_blocks([
            (Part::Exif, &exif_chunk),
            (Part::Xmp, &xmp_chunk),
            (Part::Resources, &None),
        ]);
        let mut items = Vec::new();
        let mut written_parts = BTreeSet::new();
        for (index, region) in self.layout.regions.iter().enumerate() {
            let text = self
                .texts
                .iter()
                .find(|text| text.region == index && text.changed);
            let replacement = match (region.part, text) {
                (Part::Exif, _) => exif_chunk.clone(),
                (Part::Xmp, _) => xmp_chunk.clone(),
                (
                    Part::Text,
                    Some(TextChunk {
                        text: Some(text),
                        keyword,
                        ..
                    }),
                ) => Some(png::text_chunk(keyword, text).map_err(Error::Container)?),
                (Part::Text, Some(_)) => Some(Vec::new()),
                _ => None,
            };
            match replacement {
                Some(chunk) if region.part == Part::Text => items.push(Item::Written(chunk)),
                Some(chunk)
                    if !self.unreadable_regions.contains(&index)
                        && written_parts.insert(region.part) =>
                {
                    items.push(Item::Written(chunk));
                }
                _ if self.kept(index, region) => items.push(Item::Kept(region.range.clone())),
                _ => {}
            }
            // A block the file did not have goes right after IHDR, before
            // every IDAT (PNG third edition, 5.6); the signature is the
            // first region and IHDR the second.
            if index == 1 && !new_blocks.is_empty() {
                items.push(Item::Written(new_blocks.clone()));
            }
        }
        // The media after the picture a transform carried go after `IEND`:
        // it carries them only into a file that has none of its own.
        if let Some(appended) = &self.appended {
            items.push(Item::Written(appended.trailer.clone()));
        }
        container::write(&self.source, &items).map_err(Error::Container)
    }

    /// The TIFF written: as it is where no operation changed it, else its
    /// structure laid anew with the blocks the operations changed as its
    /// IFD0's values, its strips and tiles copied.
    fn written_tiff(&self) -> Result<Written, Error> {
        let mut exif = match &self.exif {
            Some(exif) if !self.changed.is_empty() || self.unreadable_left_out => exif.clone(),
            // Nothing changed -- or no structure to lay anew, which a TIFF
            // read always has: the file as it is.
            _ => {
                let whole = [Item::Kept(0..self.source.len())];
                return container::write(&self.source, &whole).map_err(Error::Container);
            }
        };
        // IFD0 is made where it is missing, so `?` never leaves early.
        let set = |exif: &mut Exif, tag: u16, value: Option<Vec<u8>>| -> Option<()> {
            let directory = exif.directory_mut(exif::Ifd::Image)?;
            let Some(value) = value else {
                directory.remove(tag);
                return Some(());
            };
            // XMP Part 3 (1.1.6) has the packet as BYTEs; IPTC and
            // Photoshop's resources are written as UNDEFINED where the
            // file did not already give them a kind of single bytes.
            let fresh = if tag == TIFF_XMP {
                exif::KIND_BYTE
            } else {
                KIND_UNDEFINED
            };
            let kind = directory
                .entry(tag)
                .map(|entry| entry.kind)
                .filter(|kind| tiff::unit(*kind) == Some(1))
                .unwrap_or(fresh);
            directory.set(Entry {
                tag,
                kind,
                count: u32::try_from(value.len()).unwrap_or(u32::MAX),
                value,
                place: None,
            });
            Some(())
        };
        if self.changed.contains(&Model::Xmp) {
            let packet = self
                .xmp
                .as_ref()
                .filter(|packet| !packet.properties.is_empty());
            set(&mut exif, TIFF_XMP, packet.map(xmp::Packet::written));
        }
        // IIM is written where the file had it, or where it has no
        // resources to hold it.
        if self.changed.contains(&Model::Iim)
            && (exif.entry(exif::Ifd::Image, TIFF_IPTC).is_some() || self.resources.is_none())
        {
            let stream = self
                .iim
                .as_ref()
                .filter(|iim| !iim.datasets.is_empty())
                .map(Iim::written);
            set(&mut exif, TIFF_IPTC, stream);
        }
        if self.changed.contains(&Model::Resources) {
            set(&mut exif, TIFF_RESOURCES, self.resources_bytes()?);
        }
        if self.unreadable_left_out {
            for unreadable in &self.unreadable {
                // A TIFF's blocks that do not read are its XMP's, or its
                // IPTC's and Photoshop's resources', as `read_tiff` names them.
                let tags: &[u16] = if unreadable.part == Part::Xmp {
                    &[TIFF_XMP]
                } else {
                    &[TIFF_IPTC, TIFF_RESOURCES]
                };
                for tag in tags {
                    set(&mut exif, *tag, None);
                }
            }
        }
        let written = exif.written().map_err(Error::Exif)?;
        // A piece a strip wrote anew -- a JPEG stripped as a record of its
        // own, kept after the bytes read (`Exif::set_image_jpegs`) -- is no
        // copy of the file read.
        let copies: Vec<(std::ops::Range<usize>, usize)> = written
            .copies
            .into_iter()
            .filter(|(range, _)| range.end <= self.source.len())
            .collect();
        let inverse = Delta::of(&self.source, &copies);
        Ok(Written {
            bytes: written.bytes,
            inverse,
        })
    }
}

/// TIFF's kind of bytes of no stated meaning.
const KIND_UNDEFINED: u16 = 7;

/// Where the byte at `at` of the file a delta rebuilds lies in the file
/// written, where a copy holds it.
fn place_of(delta: &Delta, at: usize) -> Option<usize> {
    let mut start = 0;
    for piece in &delta.pieces {
        let length = match piece {
            Piece::Copy(range) => {
                if (start..start + range.len()).contains(&at) {
                    return Some(range.start + (at - start));
                }
                range.len()
            }
            Piece::Literal(bytes) => bytes.len(),
        };
        start += length;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::{Error, Record, Unreadable};
    use crate::container::{self, Format, Part, Region, jpeg, png};
    use crate::exif::{Exif, Ifd};
    use crate::iptc::{self, Dataset, Iim, resources};
    use crate::semantic::{Class, Property, Value};
    use crate::tiff::{self, Entry, Order};
    use crate::xmp::{self, ArrayKind, Packet};
    use crate::{Orientation, edit, strip};

    // TIFF 6.0's tags and kinds (section 2 and 8), EXIF 3.0's, XMP Part
    // 3's (1.1.6), TIFF/EP's IPTC tag and Photoshop's resources tag.
    const WIDTH: u16 = 0x0100;
    const IMAGE_DESCRIPTION: u16 = 0x010e;
    const MAKE: u16 = 0x010f;
    const ORIENTATION: u16 = 0x0112;
    const ARTIST: u16 = 0x013b;
    const XMP_TAG: u16 = 700;
    const IPTC_TAG: u16 = 33_723;
    const RESOURCES_TAG: u16 = 34_377;
    const BYTE: u16 = 1;
    const ASCII: u16 = 2;
    const SHORT: u16 = 3;
    const LONG: u16 = 4;
    const UNDEFINED: u16 = 7;

    /// The refusal of `<a/>` as XMP: no `x:xmpmeta` and no `rdf:RDF` at
    /// its root (XMP Part 1, 7.3), its first element at line 1, column 1.
    const NO_RDF: &str = "the XMP packet's element at line 1, column 1 is neither x:xmpmeta holding one rdf:RDF nor rdf:RDF";

    /// A JPEG of `segments`, then one scan of two bytes, then `trailer`
    /// after its end.
    fn jpeg_file(segments: &[Vec<u8>], trailer: &[u8]) -> Vec<u8> {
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

    /// The packet `build` makes.
    fn packet(build: impl FnOnce(&mut Packet)) -> Packet {
        let mut packet = Packet::default();
        build(&mut packet);
        packet
    }

    /// An XMP segment of the packet `build` makes.
    fn xmp_segment(build: impl FnOnce(&mut Packet)) -> Vec<u8> {
        jpeg::xmp_segment(&packet(build).written()).expect("a segment")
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

    /// Photoshop's resources holding `stream` as their IIM, with its
    /// digest.
    fn holding_iim(stream: &[u8]) -> resources::Section {
        let mut section = resources::Section::default();
        section.set_iim(stream).expect("a digest");
        section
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

    /// The APP13 segments of `section`.
    fn resources_segment(section: &resources::Section) -> Vec<u8> {
        jpeg::resources_segments(&section.written().expect("resources")).expect("segments")
    }

    /// A PNG chunk of `kind` holding `data`.
    fn chunk(kind: [u8; 4], data: &[u8]) -> Vec<u8> {
        atomos_png::framed(kind, data).expect("a chunk")
    }

    /// A PNG of one grey pixel with `before` its image data.
    fn png_file(before: &[Vec<u8>]) -> Vec<u8> {
        let mut file = b"\x89PNG\r\n\x1a\n".to_vec();
        file.extend(chunk(*b"IHDR", &[0, 0, 0, 1, 0, 0, 0, 1, 8, 0, 0, 0, 0]));
        for framed in before {
            file.extend_from_slice(framed);
        }
        file.extend(chunk(*b"IDAT", b"pixels"));
        file.extend(chunk(*b"IEND", b""));
        file
    }

    /// A TIFF whose IFD0 holds `entries`, each a tag, a kind and a value.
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

    /// The tags of IFD0 of `record`, in order.
    fn image_tags(record: &Record) -> Vec<u16> {
        record
            .exif()
            .and_then(|exif| exif.directory(Ifd::Image))
            .map_or_else(Vec::new, |directory| {
                directory.entries.iter().map(|entry| entry.tag).collect()
            })
    }

    /// Whether `haystack` holds `needle`.
    fn holds(haystack: &[u8], needle: &[u8]) -> bool {
        haystack
            .windows(needle.len())
            .any(|window| window == needle)
    }

    /// `text` as a value.
    fn text(text: &str) -> Value {
        Value::Text(text.to_owned())
    }

    /// A block named as one that does not read.
    fn named(part: Part, length: usize, reason: &str) -> Unreadable {
        Unreadable {
            part,
            length,
            reason: reason.to_owned(),
        }
    }

    /// Verifies: REQ-METADATA-19. Technique: partition. Oracle: specification.
    #[test]
    fn resources_without_an_iim_or_with_one_that_does_not_read_are_kept() {
        // IIM 4.2 (1.5): a dataset begins with the tag marker 0x1C, which
        // `n` is not.
        let rows = [
            (resolution(), Vec::new()),
            (
                holding_iim(b"no IIM"),
                vec![named(
                    Part::Resources,
                    6,
                    "the byte at 0 is no IIM tag marker",
                )],
            ),
        ];
        for (section, expected) in rows {
            let file = jpeg_file(&[resources_segment(&section)], b"");
            let record = Record::read(&file).expect("a record");
            assert_eq!(record.resources(), Some(&section));
            assert_eq!(record.iim(), None);
            assert_eq!(record.unreadable(), expected.as_slice());
            assert_eq!(record.written().expect("written").bytes, file);
        }
    }

    /// Verifies: REQ-METADATA-19. Technique: partition. Oracle: specification.
    #[test]
    fn an_xmp_packet_that_does_not_read_is_named_and_never_doubled() {
        let file = jpeg_file(&[jpeg::xmp_segment(b"<a/>").expect("a segment")], b"");
        let record = Record::read(&file).expect("a record");
        assert_eq!(
            record.unreadable(),
            [named(Part::Xmp, jpeg::XMP.len() + 4, NO_RDF)]
        );
        assert_eq!(record.xmp(), None);
        // A title is XMP's alone: no second packet is written beside the
        // one that does not read, and the file stays as it was.
        let edited = edit(&record, &[(Property::Title, Some(text("Harbour")))]).expect("edited");
        assert_eq!(edited.written().expect("written").bytes, file);
    }

    /// Verifies: REQ-METADATA-19. Technique: boundary. Oracle: specification.
    #[test]
    fn icc_chunks_not_numbered_one_to_their_count_are_named_and_carried() {
        // ICC.1 (B.4): chunks numbered from 1 to their count, each once;
        // here chunk 1 of 2 twice.
        let chunk =
            jpeg::segment(jpeg::APP2, &[jpeg::ICC, &[1, 2], b"a"].concat()).expect("a chunk");
        let file = jpeg_file(&[chunk.clone(), chunk.clone()], b"");
        let record = Record::read(&file).expect("a record");
        assert_eq!(
            record.unreadable(),
            [named(
                Part::Icc,
                2 * (jpeg::ICC.len() + 3),
                "the ICC profile's chunks are not numbered 1 to their count, each once",
            )]
        );
        let edited = edit(&record, &[(Property::Title, Some(text("Harbour")))]).expect("edited");
        let written = edited.written().expect("written").bytes;
        let again = Record::read(&written).expect("read again");
        let chunks: Vec<&[u8]> = again
            .layout()
            .all(Part::Icc)
            .map(|region| &written[region.range.clone()])
            .collect();
        assert_eq!(chunks, [chunk.as_slice(), chunk.as_slice()]);
        assert_eq!(again.value(Property::Title), Some(text("Harbour")));
    }

    /// Verifies: REQ-METADATA-17, REQ-METADATA-19. Technique: partition. Oracle: specification.
    #[test]
    fn resources_that_do_not_read_are_named_carried_and_stripped() {
        // Photoshop's image resource blocks begin with the signature
        // `8BIM`; `8BIX` is none, split over two segments.
        let first =
            jpeg::segment(jpeg::APP13, &[jpeg::RESOURCES, b"8BIX"].concat()).expect("a segment");
        let second = jpeg::segment(
            jpeg::APP13,
            &[jpeg::RESOURCES, &[4, 4, 0, 0, 0, 0, 0, 0]].concat(),
        )
        .expect("a segment");
        let file = jpeg_file(&[first.clone(), second.clone()], b"");
        let record = Record::read(&file).expect("a record");
        assert_eq!(
            record.unreadable(),
            [named(
                Part::Resources,
                12,
                "the image resource at byte 0 has no signature known",
            )]
        );
        let edited = edit(&record, &[(Property::Description, Some(text("A harbour")))])
            .expect("edited")
            .written()
            .expect("written")
            .bytes;
        assert!(holds(&edited, &[first, second].concat()));
        assert_eq!(
            Record::read(&edited)
                .expect("read again")
                .value(Property::Description),
            Some(text("A harbour"))
        );
        let stripped = strip(&record, &[Class::Proof])
            .expect("stripped")
            .written()
            .expect("written");
        assert_eq!(stripped.bytes, jpeg_file(&[], b""));
    }

    /// Verifies: REQ-METADATA-12, REQ-METADATA-19. Technique: partition. Oracle: specification.
    #[test]
    fn an_extended_xmp_whose_digest_is_not_its_guid_is_named() {
        const GUID: &str = "0123456789ABCDEF0123456789ABCDEF";
        let standard = xmp_segment(|packet| {
            packet.set_alternative(xmp::DC, "title", xmp::X_DEFAULT, "Harbour");
            packet.set(xmp::Property::new(
                xmp::XMP_NOTE,
                "HasExtendedXMP",
                xmp::Value::Simple(GUID.to_owned()),
            ));
        });
        let extension = jpeg::extended_xmp_segments(GUID.as_bytes(), b"abc").expect("segments");
        let record = Record::read(&jpeg_file(&[standard, extension], b"")).expect("a record");
        // The MD5 of `abc` is RFC 1321's (appendix A.5), written as XMP
        // Part 3 (1.1.3.1) writes a GUID: 32 upper-case hexadecimal digits.
        assert_eq!(
            record.unreadable(),
            [named(
                Part::ExtendedXmp,
                jpeg::EXTENDED_XMP.len() + 32 + 8 + 3,
                &format!(
                    "the Extended XMP's MD5 is 900150983CD24FB0D6963F7D28E17F72, where its GUID is `{GUID}`"
                ),
            )]
        );
        assert_eq!(record.value(Property::Title), Some(text("Harbour")));
        // An edit keeps the extension it could not read, and the standard
        // packet still names it: its segments are not orphaned.
        let edited = crate::edit(&record, &[(Property::Title, Some(text("Quay")))])
            .expect("edited")
            .written()
            .expect("written")
            .bytes;
        let again = Record::read(&edited).expect("read again");
        assert_eq!(again.value(Property::Title), Some(text("Quay")));
        assert_eq!(
            again
                .xmp()
                .and_then(|packet| packet.text(xmp::XMP_NOTE, "HasExtendedXMP")),
            Some(GUID)
        );
        assert_eq!(again.unreadable(), record.unreadable());
        let segments: Vec<&[u8]> = again
            .layout()
            .all(Part::ExtendedXmp)
            .map(|region| &edited[region.range.clone()])
            .collect();
        assert_eq!(
            segments,
            [&jpeg::extended_xmp_segments(GUID.as_bytes(), b"abc").expect("segments")[..]]
        );
    }

    /// Verifies: REQ-METADATA-12, REQ-METADATA-19. Technique: partition. Oracle: specification.
    #[test]
    fn an_extension_under_another_guid_is_named_and_carried_beside_the_one_joined() {
        const FOREIGN: &[u8] = b"FEDCBA9876543210FEDCBA9876543210";
        // The extension the standard packet names, whose GUID is the MD5
        // of its bytes, joins; the one under another GUID is named.
        let extension = packet(|packet| {
            packet.set_alternative(xmp::DC, "description", xmp::X_DEFAULT, "Moved out");
        })
        .written();
        let guid = atomos_hexadecimal::encode_upper(
            atomos_cryptography::digest::Checksum::Md5
                .of(&extension)
                .expect("digest"),
        );
        let standard = xmp_segment(|packet| {
            packet.set_alternative(xmp::DC, "title", xmp::X_DEFAULT, "Harbour");
            packet.set(xmp::Property::new(
                xmp::XMP_NOTE,
                "HasExtendedXMP",
                xmp::Value::Simple(guid.clone()),
            ));
        });
        let joined = jpeg::extended_xmp_segments(guid.as_bytes(), &extension).expect("segments");
        let foreign = jpeg::extended_xmp_segments(FOREIGN, b"Other").expect("segments");
        let record =
            Record::read(&jpeg_file(&[standard, joined, foreign.clone()], b"")).expect("a record");
        assert_eq!(record.value(Property::Description), Some(text("Moved out")));
        assert_eq!(
            record.unreadable(),
            [named(
                Part::ExtendedXmp,
                foreign.len() - 4,
                "an Extended XMP under another GUID than the one the standard packet names",
            )]
        );
        let edited = crate::edit(&record, &[(Property::Title, Some(text("Quay")))])
            .expect("edited")
            .written()
            .expect("written")
            .bytes;
        let again = Record::read(&edited).expect("read again");
        assert_eq!(again.value(Property::Title), Some(text("Quay")));
        assert_eq!(again.value(Property::Description), Some(text("Moved out")));
        assert!(
            again
                .layout()
                .all(Part::ExtendedXmp)
                .any(|region| edited[region.range.clone()] == foreign[..])
        );
        // The packet fits again and names no extension, so the one left is
        // named as one no GUID names.
        assert_eq!(
            again.unreadable(),
            [named(
                Part::ExtendedXmp,
                foreign.len() - 4,
                "no Extended XMP whole under the GUID the standard packet names",
            )]
        );
    }

    /// Verifies: REQ-METADATA-17, REQ-METADATA-19. Technique: partition. Oracle: specification.
    #[test]
    fn png_blocks_that_do_not_read_are_named_carried_and_stripped() {
        let keyword = [png::XMP_KEYWORD, &[0]].concat();
        let rows = [
            // No TIFF header (TIFF 6.0, section 2): EXIF does not read.
            (
                chunk(*b"eXIf", b"abcd"),
                named(
                    Part::Exif,
                    4,
                    "the EXIF block's TIFF structure: the TIFF structure has no header of a byte order and 42",
                ),
            ),
            (
                png::xmp_chunk(b"<a/>").expect("a chunk"),
                named(Part::Xmp, png::XMP_KEYWORD.len() + 5 + 4, NO_RDF),
            ),
            // XMP Part 3 (1.1.5): the packet's iTXt is never compressed.
            (
                chunk(
                    *b"iTXt",
                    &[keyword.as_slice(), &[1, 0, 0, 0], b"x"].concat(),
                ),
                named(
                    Part::Xmp,
                    keyword.len() + 5,
                    "the XMP packet is compressed, which XMP Part 3 does not allow",
                ),
            ),
            (
                chunk(*b"zTXt", b"Comment\0\0x"),
                named(
                    Part::Text,
                    10,
                    "the text is compressed, and carried as it is",
                ),
            ),
        ];
        for (framed, expected) in rows {
            let file = png_file(&[framed]);
            let record = Record::read(&file).expect("a record");
            assert_eq!(record.unreadable(), [expected]);
            assert_eq!(record.written().expect("written").bytes, file);
            let stripped = strip(&record, &[Class::Proof])
                .expect("stripped")
                .written()
                .expect("written");
            assert_eq!(stripped.bytes, png_file(&[]));
        }
    }

    /// Verifies: REQ-METADATA-21. Technique: partition. Oracle: specification.
    #[test]
    fn a_tiff_s_xmp_iptc_and_resources_are_read_from_its_ifd0() {
        let title = packet(|packet| {
            packet.set_alternative(xmp::DC, "title", xmp::X_DEFAULT, "Plate");
        });
        let caption = iim(&[(iptc::CAPTION, "A plate")]);
        let file = tiff_file(&[
            (WIDTH, SHORT, vec![1, 0]),
            (XMP_TAG, BYTE, title.written()),
            (IPTC_TAG, UNDEFINED, caption.written()),
            (
                RESOURCES_TAG,
                UNDEFINED,
                resolution().written().expect("resources"),
            ),
        ]);
        let record = Record::read(&file).expect("a record");
        assert_eq!(record.xmp(), Some(&title));
        assert_eq!(record.iim(), Some(&caption));
        assert_eq!(record.resources(), Some(&resolution()));
        assert_eq!(record.unreadable(), []);
        assert_eq!(record.value(Property::Description), Some(text("A plate")));
    }

    /// Verifies: REQ-METADATA-17, REQ-METADATA-19. Technique: partition. Oracle: specification.
    #[test]
    fn a_tiff_s_values_that_do_not_read_are_named_and_stripped() {
        let file = tiff_file(&[
            (WIDTH, SHORT, vec![1, 0]),
            (XMP_TAG, BYTE, b"<a/>".to_vec()),
            (IPTC_TAG, UNDEFINED, b"no IIM".to_vec()),
            (
                RESOURCES_TAG,
                UNDEFINED,
                b"8BIX\x04\x04\0\0\0\0\0\0".to_vec(),
            ),
        ]);
        let record = Record::read(&file).expect("a record");
        assert_eq!(
            record.unreadable(),
            [
                named(Part::Xmp, 4, NO_RDF),
                named(
                    Part::Resources,
                    12,
                    "the image resource at byte 0 has no signature known"
                ),
                named(Part::Resources, 6, "the byte at 0 is no IIM tag marker"),
            ]
        );
        assert_eq!(record.written().expect("written").bytes, file);
        let stripped = strip(&record, &[Class::Proof])
            .expect("stripped")
            .written()
            .expect("written");
        let again = Record::read(&stripped.bytes).expect("read again");
        assert_eq!(image_tags(&again), [WIDTH]);
        assert_eq!(again.unreadable(), []);
    }

    /// Verifies: REQ-METADATA-1. Technique: partition. Oracle: specification.
    #[test]
    fn a_record_names_its_file_s_format() {
        let rows = [
            (jpeg_file(&[], b""), Format::Jpeg),
            (png_file(&[]), Format::Png),
            (tiff_file(&[(WIDTH, SHORT, vec![1, 0])]), Format::Tiff),
        ];
        for (file, format) in rows {
            assert_eq!(Record::read(&file).expect("a record").format(), format);
        }
    }

    /// Verifies: REQ-METADATA-15. Technique: partition. Oracle: specification.
    #[test]
    fn the_orientation_is_exif_s_else_xmp_s_else_upright() {
        // EXIF 3.0 (tag 0x0112): 6 is a quarter turn clockwise, 8 three;
        // 9 is no orientation.
        let rows = [
            (jpeg_file(&[], b""), Orientation::UPRIGHT),
            (
                jpeg_file(
                    &[exif_segment(|exif| {
                        exif.set_short(Ifd::Image, ORIENTATION, 9);
                    })],
                    b"",
                ),
                Orientation::UPRIGHT,
            ),
            (
                jpeg_file(
                    &[exif_segment(|exif| {
                        exif.set_short(Ifd::Image, ORIENTATION, 6);
                    })],
                    b"",
                ),
                Orientation::new(1, false),
            ),
            (
                jpeg_file(
                    &[xmp_segment(|packet| {
                        packet.set(xmp::Property::new(
                            xmp::TIFF,
                            "Orientation",
                            xmp::Value::Simple("8".to_owned()),
                        ));
                    })],
                    b"",
                ),
                Orientation::new(3, false),
            ),
            // EXIF's 9 names none, so XMP's 6 is the first valid one.
            (
                jpeg_file(
                    &[
                        exif_segment(|exif| {
                            exif.set_short(Ifd::Image, ORIENTATION, 9);
                        }),
                        xmp_segment(|packet| {
                            packet.set(xmp::Property::new(
                                xmp::TIFF,
                                "Orientation",
                                xmp::Value::Simple("6".to_owned()),
                            ));
                        }),
                    ],
                    b"",
                ),
                Orientation::new(1, false),
            ),
            // A LONG is no orientation decision 0233 reads.
            (
                jpeg_file(
                    &[exif_segment(|exif| {
                        exif.set_long(Ifd::Image, ORIENTATION, 6);
                    })],
                    b"",
                ),
                Orientation::UPRIGHT,
            ),
        ];
        for (file, orientation) in rows {
            assert_eq!(
                Record::read(&file).expect("a record").orientation(),
                orientation
            );
        }
    }

    /// Verifies: REQ-METADATA-17. Technique: boundary. Oracle: specification.
    #[test]
    fn a_strip_that_empties_every_block_of_a_jpeg_leaves_the_bare_file() {
        let file = jpeg_file(
            &[
                exif_segment(|exif| exif.set_text(Ifd::Image, ARTIST, "Ada")),
                xmp_segment(|packet| {
                    packet.set_texts(xmp::DC, "creator", ArrayKind::Seq, &["Ada"]);
                }),
                resources_segment(&holding_iim(&iim(&[(iptc::BYLINE, "Ada")]).written())),
            ],
            b"",
        );
        let record = Record::read(&file).expect("a record");
        let written = strip(&record, &[Class::Personal])
            .expect("stripped")
            .written()
            .expect("written");
        assert_eq!(written.bytes, jpeg_file(&[], b""));
        assert_eq!(
            written.inverse.applied(&written.bytes).expect("applied"),
            file
        );
    }

    /// Verifies: REQ-METADATA-7, REQ-METADATA-17. Technique: boundary. Oracle: specification.
    #[test]
    fn a_strip_that_empties_every_block_of_a_png_leaves_the_bare_file() {
        let mut exif = Exif::empty(Order::Big);
        exif.set_text(Ifd::Image, ARTIST, "Ada");
        let creator = packet(|packet| {
            packet.set_texts(xmp::DC, "creator", ArrayKind::Seq, &["Ada"]);
        });
        let file = png_file(&[
            png::exif_chunk(&exif.written().expect("an EXIF block").bytes).expect("a chunk"),
            png::xmp_chunk(&creator.written()).expect("a chunk"),
            png::text_chunk("Author", "Ada").expect("a chunk"),
            chunk(*b"zTXt", b"Comment\0\0x"),
        ]);
        let record = Record::read(&file).expect("a record");
        let written = strip(&record, &[Class::Personal])
            .expect("stripped")
            .written()
            .expect("written");
        assert_eq!(written.bytes, png_file(&[]));
        assert_eq!(
            written.inverse.applied(&written.bytes).expect("applied"),
            file
        );
    }

    /// Verifies: REQ-METADATA-16. Technique: partition. Oracle: specification.
    #[test]
    fn a_png_edit_of_its_text_alone_writes_that_chunk_alone() {
        let file = png_file(&[png::text_chunk("Title", "Old").expect("a chunk")]);
        let edited = edit(
            &Record::read(&file).expect("a record"),
            &[(Property::Title, Some(text("New")))],
        )
        .expect("edited");
        assert_eq!(
            edited.written().expect("written").bytes,
            png_file(&[png::text_chunk("Title", "New").expect("a chunk")])
        );
    }

    /// Verifies: REQ-METADATA-12. Technique: boundary. Oracle: specification.
    #[test]
    fn an_extended_xmp_read_goes_when_its_packet_fits_again() {
        let long = "a".repeat(70_000);
        let titled = edit(
            &Record::read(&jpeg_file(&[], b"")).expect("a record"),
            &[(Property::Title, Some(text(&long)))],
        )
        .expect("edited");
        let extended = Record::read(&titled.written().expect("written").bytes).expect("read again");
        assert!(extended.layout().all(Part::ExtendedXmp).next().is_some());
        assert_eq!(extended.value(Property::Title), Some(text(&long)));
        let short = edit(&extended, &[(Property::Title, Some(text("Short")))]).expect("edited");
        let again = Record::read(&short.written().expect("written").bytes).expect("read again");
        assert_eq!(again.layout().all(Part::ExtendedXmp).count(), 0);
        assert_eq!(
            again.xmp(),
            Some(&packet(|packet| {
                packet.set_alternative(xmp::DC, "title", xmp::X_DEFAULT, "Short");
            }))
        );
        assert_eq!(again.unreadable(), []);
    }

    /// The payload of a Multi-Picture Format index of two images, the
    /// second at `offset` from the MP endian field (CIPA DC-007, 5.2).
    fn multi_picture(offset: u32) -> Vec<u8> {
        let mut payload = b"MPF\0MM\0*\0\0\0\x08".to_vec();
        // One entry, MPEntry: UNDEFINED, 32 bytes at 26.
        payload.extend_from_slice(&[0, 1, 0xb0, 0x02, 0, 7, 0, 0, 0, 32, 0, 0, 0, 26, 0, 0, 0, 0]);
        for image_offset in [0, offset] {
            payload.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 9]);
            payload.extend_from_slice(&image_offset.to_be_bytes());
            payload.extend_from_slice(&[0, 0, 0, 0]);
        }
        payload
    }

    /// A JPEG of a Multi-Picture Format index naming its second image at
    /// `offset`, then a packet of `title`, then `trailer`.
    fn indexed(offset: u32, title: &str, trailer: &[u8]) -> Vec<u8> {
        jpeg_file(
            &[
                jpeg::segment(jpeg::APP2, &multi_picture(offset)).expect("a segment"),
                xmp_segment(|packet| {
                    packet.set_alternative(xmp::DC, "title", xmp::X_DEFAULT, title);
                }),
            ],
            trailer,
        )
    }

    /// The region of `part` in `file`.
    fn region(file: &[u8], part: Part) -> Region {
        Record::read(file)
            .expect("a record")
            .layout()
            .all(part)
            .next()
            .expect("a region")
            .clone()
    }

    /// Where the MP endian field of the index at `index` lies.
    fn endian_field(index: &Region) -> usize {
        index.range.start + 4 + jpeg::MULTI_PICTURE.len()
    }

    /// Verifies: REQ-METADATA-5. Technique: boundary. Oracle: specification.
    #[test]
    fn a_grown_block_after_the_index_moves_its_image_offsets() {
        let second = jpeg_file(&[], b"");
        let measured = indexed(0, "short", &second);
        let endian = endian_field(&region(&measured, Part::MultiPicture));
        let offset = measured.len() - second.len() - endian;
        let file = indexed(u32::try_from(offset).expect("an offset"), "short", &second);
        let record = Record::read(&file).expect("a record");
        let grown = edit(
            &record,
            &[(Property::Title, Some(text(&"long ".repeat(100))))],
        )
        .expect("edited");
        let written = grown.written().expect("written");
        let index = region(&written.bytes, Part::MultiPicture);
        let payload = jpeg::payload(&written.bytes, &index);
        // The second entry's offset: at 26 + 16 + 8 after `MPF\0`.
        let moved = u32::from_be_bytes(payload[54..58].try_into().expect("four bytes"));
        let growth = written.bytes.len() - file.len();
        assert_eq!(usize::try_from(moved).expect("an offset"), offset + growth);
        assert!(written.bytes.ends_with(&second));
        assert_eq!(
            written.inverse.applied(&written.bytes).expect("applied"),
            file
        );
    }

    /// Verifies: REQ-METADATA-5. Technique: fault-injection. Oracle: specification.
    #[test]
    fn an_image_offset_into_a_block_written_anew_is_refused() {
        let measured = indexed(0, "short", b"");
        let endian = endian_field(&region(&measured, Part::MultiPicture));
        // The second image named four bytes into the packet's segment,
        // which the edit writes anew: it is nowhere in the file written.
        let inside = region(&measured, Part::Xmp).range.start + 4;
        let file = indexed(
            u32::try_from(inside - endian).expect("an offset"),
            "short",
            b"",
        );
        let edited = edit(
            &Record::read(&file).expect("a record"),
            &[(Property::Title, Some(text("long")))],
        )
        .expect("edited");
        assert!(matches!(
            edited.written(),
            Err(Error::Container(container::Error::Picture(at))) if at == inside
        ));
    }

    /// Verifies: REQ-METADATA-17. Technique: partition. Oracle: specification.
    #[test]
    fn a_strip_of_derived_data_leaves_the_index_and_its_images_out() {
        let file = jpeg_file(
            &[jpeg::segment(jpeg::APP2, &multi_picture(0)).expect("a segment")],
            &jpeg_file(&[], b""),
        );
        let stripped = strip(&Record::read(&file).expect("a record"), &[Class::Derived])
            .expect("stripped")
            .written()
            .expect("written");
        assert_eq!(stripped.bytes, jpeg_file(&[], b""));
        assert_eq!(
            stripped.inverse.applied(&stripped.bytes).expect("applied"),
            file
        );
    }

    /// Verifies: REQ-METADATA-16, REQ-METADATA-21. Technique: partition. Oracle: specification.
    #[test]
    fn a_tiff_edit_of_exif_alone_writes_no_xmp() {
        let file = tiff_file(&[
            (WIDTH, SHORT, vec![1, 0]),
            (IMAGE_DESCRIPTION, ASCII, b"Old\0".to_vec()),
        ]);
        let edited = edit(
            &Record::read(&file).expect("a record"),
            &[(Property::Description, Some(text("New")))],
        )
        .expect("edited");
        let again = Record::read(&edited.written().expect("written").bytes).expect("read again");
        assert_eq!(again.value(Property::Description), Some(text("New")));
        assert_eq!(image_tags(&again), [WIDTH, IMAGE_DESCRIPTION]);
        assert_eq!(again.xmp(), None);
    }

    /// Verifies: REQ-METADATA-13, REQ-METADATA-21. Technique: decision-table. Oracle: specification.
    #[test]
    fn a_tiff_s_iptc_keeps_a_kind_of_single_bytes_and_else_becomes_undefined() {
        // TIFF/EP gives IPTC as UNDEFINED or BYTE; a stream held as LONGs,
        // as Photoshop writes it, is written anew as UNDEFINED.
        let mut kiel = iim(&[(iptc::CITY, "Kiel")]);
        kiel.padding = 3;
        let in_resources = holding_iim(&iim(&[(iptc::CITY, "Kiel")]).written());
        let rows = [
            (IPTC_TAG, LONG, kiel.written(), UNDEFINED),
            (
                RESOURCES_TAG,
                BYTE,
                in_resources.written().expect("resources"),
                BYTE,
            ),
        ];
        for (tag, kind, value, expected) in rows {
            let file = tiff_file(&[(WIDTH, SHORT, vec![1, 0]), (tag, kind, value)]);
            let edited = edit(
                &Record::read(&file).expect("a record"),
                &[(Property::City, Some(text("Berlin")))],
            )
            .expect("edited");
            let again =
                Record::read(&edited.written().expect("written").bytes).expect("read again");
            assert_eq!(again.value(Property::City), Some(text("Berlin")));
            assert_eq!(
                again
                    .exif()
                    .and_then(|exif| exif.entry(Ifd::Image, tag))
                    .map(|entry| entry.kind),
                Some(expected)
            );
            assert_eq!(
                again.iim().map(|iim| iim.datasets.clone()),
                Some(vec![Dataset {
                    tag: iptc::CITY,
                    value: b"Berlin".to_vec(),
                }])
            );
            assert_eq!(image_tags(&again), [WIDTH, tag]);
        }
    }

    /// Verifies: REQ-METADATA-17, REQ-METADATA-21. Technique: boundary. Oracle: specification.
    #[test]
    fn a_tiff_strip_that_empties_its_xmp_takes_the_value_out() {
        let creator = packet(|packet| {
            packet.set_texts(xmp::DC, "creator", ArrayKind::Seq, &["Ada"]);
        });
        let file = tiff_file(&[
            (WIDTH, SHORT, vec![1, 0]),
            (XMP_TAG, BYTE, creator.written()),
        ]);
        let stripped = strip(&Record::read(&file).expect("a record"), &[Class::Personal])
            .expect("stripped")
            .written()
            .expect("written");
        let again = Record::read(&stripped.bytes).expect("read again");
        assert_eq!(image_tags(&again), [WIDTH]);
        assert_eq!(again.xmp(), None);
    }

    /// Verifies: REQ-METADATA-12, REQ-METADATA-19. Technique: partition. Oracle: specification.
    #[test]
    fn a_further_packet_an_unread_exif_and_an_unnamed_extension_are_named() {
        let broken = jpeg::exif_segment(b"abcd").expect("a segment");
        let first = xmp_segment(|packet| {
            packet.set_alternative(xmp::DC, "title", xmp::X_DEFAULT, "First");
        });
        let further = xmp_segment(|packet| {
            packet.set_alternative(xmp::DC, "title", xmp::X_DEFAULT, "Second");
        });
        let further_length = further.len() - 4;
        // XMP Part 3 (1.1.3.1): an extension is joined only under the GUID
        // the standard packet names, and this one names none.
        let extension = jpeg::extended_xmp_segments(b"0123456789ABCDEF0123456789ABCDEF", b"abc")
            .expect("segments");
        let file = jpeg_file(&[broken, first, further, extension], b"");
        let record = Record::read(&file).expect("a record");
        assert_eq!(
            record.unreadable(),
            [
                named(
                    Part::Exif,
                    jpeg::EXIF.len() + 4,
                    "the EXIF block's TIFF structure: the TIFF structure has no header of a byte order and 42",
                ),
                named(
                    Part::Xmp,
                    further_length,
                    "a further XMP block, which readers do not read",
                ),
                named(
                    Part::ExtendedXmp,
                    jpeg::EXTENDED_XMP.len() + 32 + 8 + 3,
                    "no Extended XMP whole under the GUID the standard packet names",
                ),
            ]
        );
        assert_eq!(record.value(Property::Title), Some(text("First")));
    }

    /// Verifies: REQ-METADATA-14, REQ-METADATA-15. Technique: partition. Oracle: specification.
    #[test]
    fn values_and_held_name_the_properties_a_file_holds() {
        let file = jpeg_file(
            &[
                exif_segment(|exif| {
                    exif.set_text(Ifd::Image, ARTIST, "Ada");
                    exif.set_text(Ifd::Image, MAKE, "Camera Maker");
                }),
                xmp_segment(|packet| {
                    packet.set_alternative(xmp::DC, "title", xmp::X_DEFAULT, "Harbour");
                    packet.set_texts(xmp::DC, "creator", ArrayKind::Seq, &["Ada"]);
                }),
            ],
            b"",
        );
        let record = Record::read(&file).expect("a record");
        assert_eq!(
            record.values(),
            [
                (Property::Title, text("Harbour")),
                (Property::Creator, Value::Texts(vec!["Ada".to_owned()])),
                (Property::CameraMake, text("Camera Maker")),
            ]
        );
        // The creator in EXIF's Artist and in XMP's dc:creator: two forms.
        assert_eq!(
            record.held(&[Class::Personal]).properties,
            [(Property::Creator, 2)]
        );
        assert_eq!(
            record.held(&[Class::Technical, Class::Derived]).properties,
            [(Property::CameraMake, 1)]
        );
        assert_eq!(record.held(&[Class::Personal]).unread, []);
    }

    /// Verifies: REQ-METADATA-5. Technique: boundary. Oracle: specification.
    #[test]
    fn blocks_written_before_the_index_leave_its_offsets_as_they_were() {
        // CIPA DC-007 (5.2): offsets are measured from the index's own MP
        // endian field, so what grows before the index moves the images
        // and the index alike.
        let second = jpeg_file(&[], b"");
        let build = |offset: u32| {
            jpeg_file(
                &[jpeg::segment(jpeg::APP2, &multi_picture(offset)).expect("a segment")],
                &second,
            )
        };
        let measured = build(0);
        let endian = endian_field(&region(&measured, Part::MultiPicture));
        let file = build(u32::try_from(measured.len() - second.len() - endian).expect("an offset"));
        let edited = edit(
            &Record::read(&file).expect("a record"),
            &[(Property::Description, Some(text("A harbour")))],
        )
        .expect("edited");
        let written = edited.written().expect("written");
        let index = region(&written.bytes, Part::MultiPicture);
        assert_eq!(
            jpeg::payload(&written.bytes, &index),
            jpeg::payload(&file, &region(&file, Part::MultiPicture))
        );
        assert!(written.bytes.ends_with(&second));
        assert_eq!(
            written.inverse.applied(&written.bytes).expect("applied"),
            file
        );
    }

    /// Verifies: REQ-METADATA-7. Technique: partition. Oracle: specification.
    #[test]
    fn a_png_s_new_blocks_go_right_after_its_header() {
        let edited = edit(
            &Record::read(&png_file(&[])).expect("a record"),
            &[(Property::Description, Some(text("A harbour")))],
        )
        .expect("edited");
        let written = edited.written().expect("written").bytes;
        let again = Record::read(&written).expect("read again");
        let parts: Vec<Part> = again
            .layout()
            .regions
            .iter()
            .map(|region| region.part)
            .collect();
        // The signature, IHDR, then EXIF and XMP, then IDAT and IEND.
        assert_eq!(
            parts,
            [
                Part::Framing,
                Part::Content,
                Part::Exif,
                Part::Xmp,
                Part::Content,
                Part::Framing,
            ]
        );
        assert_eq!(again.value(Property::Description), Some(text("A harbour")));
    }

    atomos_error::error! {
        /// A block's refusal whose message already says its cause's.
        #[error("the packet does not read: the limit is reached")]
        #[derive(Debug)]
        struct Unread(#[source] Limited);
    }

    atomos_error::error! {
        /// The cause the refusal above repeats.
        #[error("the limit is reached")]
        #[derive(Debug)]
        struct Limited;
    }

    /// Verifies: REQ-METADATA-19. Technique: example (clarity round 44,
    /// A44-3). Oracle: specification -- a block's reason is said as
    /// `atomos_error::said` says every error, a cause its message already
    /// says said once.
    #[test]
    fn a_block_s_reason_says_a_cause_its_message_repeats_once() {
        let mut record = Record::read(&jpeg_file(&[], b"")).expect("a record");
        record.unread(Part::Xmp, 4, &Unread(Limited), None);
        assert_eq!(
            record.unreadable(),
            [named(
                Part::Xmp,
                4,
                "the packet does not read: the limit is reached"
            )]
        );
    }
}
