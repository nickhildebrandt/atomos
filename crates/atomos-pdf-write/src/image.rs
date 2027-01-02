// SPDX-License-Identifier: Apache-2.0

//! New documents of image pages, written to PDF/A-2b's rules (ISO 19005-2,
//! level B): a page an image, its size in points from its pixels and its
//! resolution, its turn its `/Rotate`. The Document Scanner saves its
//! documents so (decision 0254 §6).
//!
//! An image is a JPEG, written as it was given (`DCTDecode`) and never
//! encoded again, or eight-bit samples deflated (`FlateDecode`), an alpha
//! plane beside them a soft mask (`/SMask`, a `DeviceGray` image). Its
//! colours are grey or RGB: `DeviceGray` and `DeviceRGB`, which PDF/A-2
//! allows under an RGB output intent (ISO 19005-2 section 6.2.4.3). CMYK is
//! not written: `DeviceCMYK` needs a CMYK output intent, and atomos has no
//! CMYK profile to embed.
//!
//! Each requirement of PDF/A-2b the file meets holds by construction. The
//! file does not claim the conformance (no `pdfaid` part and conformance,
//! section 6.6.4) until veraPDF has passed the Document Scanner's files in
//! the lab (D-20261227-2102): a claim is written only with its proof.
//!
//! - the header `%PDF-1.7` and its comment of four bytes above 127, and
//!   the trailer's `/ID`, as every whole file has them; no encryption;
//! - the catalogue's `/OutputIntents`, one `/GTS_PDFA1` intent whose
//!   `/DestOutputProfile` is sRGB's ICC profile ([`Profile::srgb`], `/N 3`;
//!   section 6.2.3);
//! - the catalogue's `/Metadata`, an XMP packet in a stream that is not
//!   compressed (section 6.6.2.1), saying the title, the creator tool, the
//!   producer and both dates of the document information dictionary, each
//!   pair the same value (section 6.6.3);
//! - every page within 3 to 14 400 points each way and every integer
//!   within PDF/A-2's largest, every string within its longest (section
//!   6.1.13): a page or a text past them is refused, never cut.
//!
//! The file is proven by a fresh read that holds each object as it was
//! written ([`Reopen`]).

use std::fmt::Write as _;
use std::io;
use std::sync::Arc;

use atomos_colour::Profile;
use atomos_pdf_syntax::Bytes;
use atomos_pdf_syntax::object::DateTime;

use crate::clean::{Uncopied, Whole, prove_new};
use crate::flate::deflated;
use crate::object::{self, Dictionary, Indirect, Object, Real, Reference, Stream, write_object};
use crate::reopen::Reopen;
use crate::whole::whole;

/// The document information's producer: the writer's name.
pub const PRODUCER: &str = "atomos";

/// The output condition of the output intent: sRGB's registered name, as
/// its profile describes itself.
const OUTPUT_CONDITION: &str = "sRGB IEC61966-2.1";

/// The longest string PDF/A-2 allows, in bytes (ISO 19005-2 section
/// 6.1.13).
const LONGEST_STRING: usize = 32_767;

/// The fewest points a page may measure each way (ISO 19005-2 section
/// 6.1.13).
const SMALLEST_PAGE: f64 = 3.0;

/// The most points a page may measure each way (ISO 19005-2 section
/// 6.1.13).
const LARGEST_PAGE: f64 = 14_400.0;

/// The objects before the first page's: the catalogue, the page tree, the
/// metadata, the output intent's profile and the document information.
const FIRST_PAGE: u32 = 6;

/// The colours of an image's samples.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Colour {
    /// One sample of grey a pixel: `DeviceGray`.
    Grey,
    /// Red, green and blue: `DeviceRGB`.
    Rgb,
}

impl Colour {
    /// The samples a pixel has.
    fn channels(self) -> u64 {
        match self {
            Self::Grey => 1,
            Self::Rgb => 3,
        }
    }

    /// The colour space a PDF names it by.
    fn space(self) -> &'static str {
        match self {
            Self::Grey => "DeviceGray",
            Self::Rgb => "DeviceRGB",
        }
    }
}

atomos_error::error! {
    /// Why an image was not made of samples.
    #[derive(Debug)]
    pub enum Unencoded {
        /// The samples, or the alpha plane's, are not as many as the image's
        /// size and colour say, or there are none.
        #[error("the samples are not as many as the image's size and colour say")]
        Samples,
        /// zlib could not compress them.
        #[error("the samples could not be compressed")]
        Compressed(#[source] io::Error),
    }
}

/// A page's image, encoded as the file holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Image {
    width: u32,
    height: u32,
    colour: Colour,
    filter: &'static str,
    data: Arc<[u8]>,
    mask: Option<Arc<[u8]>>,
}

impl Image {
    /// The JPEG `data`, `width` by `height` pixels of `colour`, as its own
    /// header says them: written as it is (`DCTDecode`), never encoded
    /// again. The writer reads no JPEG; the size and colour given are the
    /// file's.
    #[must_use]
    pub fn jpeg(data: Arc<[u8]>, width: u32, height: u32, colour: Colour) -> Self {
        Self {
            width,
            height,
            colour,
            filter: "DCTDecode",
            data,
            mask: None,
        }
    }

    /// `width` by `height` pixels of `colour`, eight bits a sample, row by
    /// row from the top, and `alpha`, a sample a pixel, where they have
    /// one: deflated (`FlateDecode`), the alpha plane a soft mask.
    ///
    /// # Errors
    ///
    /// [`Unencoded`] as named.
    pub fn samples(
        width: u32,
        height: u32,
        colour: Colour,
        samples: &[u8],
        alpha: Option<&[u8]>,
    ) -> Result<Self, Unencoded> {
        let pixels = u64::from(width) * u64::from(height);
        let whole = |plane: &[u8], channels: u64| {
            pixels > 0 && u64::try_from(plane.len()).ok() == pixels.checked_mul(channels)
        };
        if !whole(samples, colour.channels()) || !alpha.is_none_or(|alpha| whole(alpha, 1)) {
            return Err(Unencoded::Samples);
        }
        let mask = alpha
            .map(|alpha| deflated(alpha).map(Arc::from))
            .transpose()
            .map_err(Unencoded::Compressed)?;
        Ok(Self {
            width,
            height,
            colour,
            filter: "FlateDecode",
            data: Arc::from(deflated(samples).map_err(Unencoded::Compressed)?),
            mask,
        })
    }

    /// The bytes its streams hold: how two encodings of one image are
    /// weighed.
    #[must_use]
    pub fn encoded_bytes(&self) -> usize {
        self.data.len() + self.mask.as_ref().map_or(0, |mask| mask.len())
    }

    /// Its image `XObject` of `data`, of `space`, with `mask` its soft
    /// mask.
    fn stream(&self, space: Colour, data: &Arc<[u8]>, mask: Option<Reference>) -> Stream {
        let dictionary = Dictionary::new()
            .with("Type", "XObject")
            .with("Subtype", "Image")
            .with("Width", i64::from(self.width))
            .with("Height", i64::from(self.height))
            .with("ColorSpace", space.space())
            .with("BitsPerComponent", 8_i64)
            .with("Filter", self.filter)
            .with("SMask", mask.map_or(Object::Null, Object::Reference));
        Stream::new(dictionary, Arc::clone(data))
    }
}

/// A turn of a page clockwise, as its `/Rotate` says it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Turn {
    /// As the image is.
    Upright,
    /// A quarter turn clockwise.
    Right,
    /// Half a turn.
    Half,
    /// A quarter turn anticlockwise.
    Left,
}

impl Turn {
    /// The degrees clockwise.
    fn degrees(self) -> i64 {
        match self {
            Self::Upright => 0,
            Self::Right => 90,
            Self::Half => 180,
            Self::Left => 270,
        }
    }
}

/// A page: one image, filling it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Page {
    /// Its image.
    pub image: Image,
    /// The image's resolution in dots per inch, by which its pixels are
    /// points, 72 an inch.
    pub resolution: u32,
    /// The page's turn as it is shown.
    pub turn: Turn,
}

/// What the document says of itself, in its document information
/// dictionary and its XMP metadata alike.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Information {
    /// Its title, where it has one.
    pub title: Option<String>,
    /// The program that made it, as "atomos Document Scanner".
    pub creator: String,
    /// When it was made, which is when it was last changed.
    pub created: DateTime,
}

/// A new document of image pages.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageDocument {
    /// Its pages, in their order.
    pub pages: Vec<Page>,
    /// What it says of itself.
    pub information: Information,
}

atomos_error::error! {
    /// Why a new document -- of image pages ([`write()`]) or of text
    /// ([`crate::text::write`]) -- was not written.
    #[derive(Debug)]
    pub enum Unwritten {
        /// It has no page.
        #[error("a document of no pages is not written")]
        Empty,
        /// Page `page`, from one, is not 3 to 14 400 points each way at its
        /// resolution, or is wider or higher in pixels than a PDF/A integer
        /// says.
        #[error("page {page} is not 3 to 14 400 points each way at its resolution")]
        Size {
            /// The page, from one.
            page: usize,
        },
        /// The entry `key` of the document information holds a character XML
        /// 1.0 cannot hold, or is longer than a PDF/A string.
        #[error("the document's {key} cannot be written in PDF/A's metadata")]
        Text {
            /// The entry: `Title` or `Creator`.
            key: &'static str,
        },
        /// The date is none a PDF writes: a field out of its range, or an
        /// offset's hours and minutes of two signs.
        #[error("the document's date is no date a PDF writes")]
        Date,
        /// The output intent's profile could not be written.
        #[error("the output intent's profile could not be written")]
        Profile(#[source] atomos_colour::Unusable),
        /// The file's streams could not be compressed.
        #[error("the document could not be compressed")]
        Compressed(#[source] io::Error),
        /// The fresh read did not hold the file as it was written.
        #[error("the document does not read back as it was written")]
        Unproven(#[source] Uncopied),
        /// A text holds `character`, which no standard face's encoding holds
        /// (`crate::text`).
        #[error("{character:?} is no character the standard faces' encoding holds")]
        Character {
            /// The first such character.
            character: char,
        },
        /// The fresh read of a document of text does not show the lines that
        /// were set.
        #[error("the document's pages do not read back as the lines that were set")]
        Unread,
    }
}

/// `document` written to PDF/A-2b's rules, proven by `reopen`.
///
/// # Errors
///
/// [`Unwritten`] as named.
pub fn write(document: &ImageDocument, reopen: &dyn Reopen) -> Result<Whole, Unwritten> {
    if document.pages.is_empty() {
        return Err(Unwritten::Empty);
    }
    let information = &document.information;
    let title = information
        .title
        .as_deref()
        .map(|title| text(title, "Title"))
        .transpose()?;
    let creator = text(&information.creator, "Creator")?;
    let (date, moment) = dates(information.created)?;
    let mut pages = Vec::new();
    let mut kids = Vec::new();
    for (index, page) in document.pages.iter().enumerate() {
        let number = FIRST_PAGE + u32::try_from(pages.len()).unwrap_or(u32::MAX);
        kids.push(Object::Reference(Reference::new(number)));
        pages.extend(page_objects(page, index + 1, number)?);
    }
    let intent = Dictionary::new()
        .with("Type", "OutputIntent")
        .with("S", "GTS_PDFA1")
        .with(
            "OutputConditionIdentifier",
            object::String::text(OUTPUT_CONDITION),
        )
        .with("Info", object::String::text(OUTPUT_CONDITION))
        .with("DestOutputProfile", Reference::new(4));
    let catalogue = Dictionary::new()
        .with("Type", "Catalog")
        .with("Pages", Reference::new(2))
        .with("Metadata", Reference::new(3))
        .with("OutputIntents", vec![Object::Dictionary(intent)]);
    let tree = Dictionary::new()
        .with("Type", "Pages")
        .with(
            "Count",
            i64::try_from(document.pages.len()).unwrap_or(i64::MAX),
        )
        .with("Kids", kids);
    let metadata = Stream::new(
        Dictionary::new()
            .with("Type", "Metadata")
            .with("Subtype", "XML"),
        metadata(information, &moment),
    );
    let profile = Profile::srgb().encoded().map_err(Unwritten::Profile)?;
    let profile = Stream::new(
        Dictionary::new()
            .with("N", 3_i64)
            .with("Filter", "FlateDecode"),
        deflated(&profile).map_err(Unwritten::Compressed)?,
    );
    let info = Dictionary::new()
        .with("Title", title.map_or(Object::Null, Object::String))
        .with("Creator", creator)
        .with("Producer", object::String::text(PRODUCER))
        .with("CreationDate", date.clone())
        .with("ModDate", date);
    let mut objects = vec![
        Indirect::from(catalogue),
        Indirect::from(tree),
        Indirect::from(metadata),
        Indirect::from(profile),
        Indirect::from(info),
    ];
    objects.append(&mut pages);
    let trailer = Dictionary::new()
        .with("Root", Reference::new(1))
        .with("Info", Reference::new(5));
    let bytes = whole("1.7", &objects, trailer).map_err(Unwritten::Compressed)?;
    prove_new(Bytes::from(bytes), &objects, reopen, None).map_err(Unwritten::Unproven)
}

/// The objects of `page`, page `ordinal` from one, from object `number`
/// on: the page, its content stream, its image and the image's soft mask
/// where it has one.
fn page_objects(page: &Page, ordinal: usize, number: u32) -> Result<Vec<Indirect>, Unwritten> {
    let image = &page.image;
    let size = |pixels| points(pixels, page.resolution).ok_or(Unwritten::Size { page: ordinal });
    let (width, height) = (size(image.width)?, size(image.height)?);
    let mut content = b"q ".to_vec();
    write_object(&Object::Real(width), &mut content);
    content.extend_from_slice(b" 0 0 ");
    write_object(&Object::Real(height), &mut content);
    content.extend_from_slice(b" 0 0 cm /Im0 Do Q\n");
    let resources = Dictionary::new().with(
        "XObject",
        Dictionary::new().with("Im0", Reference::new(number + 2)),
    );
    let dictionary = Dictionary::new()
        .with("Type", "Page")
        .with("Parent", Reference::new(2))
        .with(
            "MediaBox",
            vec![
                Object::Integer(0),
                Object::Integer(0),
                Object::Real(width),
                Object::Real(height),
            ],
        )
        .with("Rotate", page.turn.degrees())
        .with("Resources", resources)
        .with("Contents", Reference::new(number + 1));
    let mask = image
        .mask
        .as_ref()
        .map(|mask| (Reference::new(number + 3), mask));
    let mut objects = vec![
        Indirect::from(dictionary),
        Indirect::from(Stream::new(Dictionary::new(), content)),
        Indirect::from(image.stream(
            image.colour,
            &image.data,
            mask.map(|(reference, _)| reference),
        )),
    ];
    objects.extend(mask.map(|(_, mask)| Indirect::from(image.stream(Colour::Grey, mask, None))));
    Ok(objects)
}

/// `pixels` at `resolution` dots per inch as points, 72 an inch, where
/// they are a page's within PDF/A-2's limits (ISO 19005-2 section 6.1.13):
/// 3 to 14 400 points, and no more pixels than its largest integer.
fn points(pixels: u32, resolution: u32) -> Option<Real> {
    i32::try_from(pixels).ok()?;
    let points = f64::from(pixels) * 72.0 / f64::from(resolution);
    (SMALLEST_PAGE..=LARGEST_PAGE)
        .contains(&points)
        .then(|| Real::new(points))
        .flatten()
}

/// `value` as the document information's entry `key` writes it, where the
/// metadata's XML can hold each of its characters and the string is no
/// longer than PDF/A-2's longest.
pub(crate) fn text(value: &str, key: &'static str) -> Result<object::String, Unwritten> {
    let string = object::String::text(value);
    if value.chars().all(atomos_xml::holds) && string.as_bytes().len() <= LONGEST_STRING {
        Ok(string)
    } else {
        Err(Unwritten::Text { key })
    }
}

/// `date` as the document information writes it (ISO 32000-1 section
/// 7.9.4, `D:YYYYMMDDHHmmSS+HH'mm'`) and as XMP does (ISO 8601 with its
/// offset), where the one reader of PDF reads the first back as `date`:
/// every field in its range, the offset's hours and minutes of one sign.
pub(crate) fn dates(date: DateTime) -> Result<(object::String, String), Unwritten> {
    let sign = if date.utc_offset_hour < 0 || date.utc_offset_minute < 0 {
        '-'
    } else {
        '+'
    };
    let (hours, minutes) = (
        date.utc_offset_hour.unsigned_abs(),
        date.utc_offset_minute.unsigned_abs(),
    );
    let pdf = format!(
        "D:{:04}{:02}{:02}{:02}{:02}{:02}{sign}{hours:02}'{minutes:02}'",
        date.year, date.month, date.day, date.hour, date.minute, date.second,
    );
    if DateTime::read(pdf.as_bytes()).ok() != Some(date) {
        return Err(Unwritten::Date);
    }
    let xmp = format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}{sign}{hours:02}:{minutes:02}",
        date.year, date.month, date.day, date.hour, date.minute, date.second,
    );
    Ok((object::String::new(pdf.as_bytes()), xmp))
}

/// The XMP packet of `information`, made at `moment` (ISO 8601): every
/// entry of the document information in its XMP property (ISO 19005-2
/// section 6.6.3) -- `/Title` as `dc:title`, `/Creator` as
/// `xmp:CreatorTool`, `/Producer` as `pdf:Producer`, `/CreationDate` and
/// `/ModDate` as `xmp:CreateDate` and `xmp:ModifyDate` -- each text escaped
/// by the one XML escaping. The packet's header names no encoding and no
/// length (section 6.6.2.1): its byte order mark says UTF-8.
fn metadata(information: &Information, moment: &str) -> Vec<u8> {
    let mut packet = String::from(
        "<?xpacket begin=\"\u{feff}\" id=\"W5M0MpCehiHzreSzNTczkc9d\"?>\n\
         <x:xmpmeta xmlns:x=\"adobe:ns:meta/\">\n\
         <rdf:RDF xmlns:rdf=\"http://www.w3.org/1999/02/22-rdf-syntax-ns#\">\n\
         <rdf:Description rdf:about=\"\"\n \
         xmlns:dc=\"http://purl.org/dc/elements/1.1/\"\n \
         xmlns:pdf=\"http://ns.adobe.com/pdf/1.3/\"\n \
         xmlns:xmp=\"http://ns.adobe.com/xap/1.0/\">\n",
    );
    if let Some(title) = &information.title {
        let _ = writeln!(
            packet,
            "<dc:title><rdf:Alt><rdf:li xml:lang=\"x-default\">{}</rdf:li></rdf:Alt></dc:title>",
            atomos_xml::escaped(title),
        );
    }
    let _ = write!(
        packet,
        "<xmp:CreatorTool>{}</xmp:CreatorTool>\n\
         <xmp:CreateDate>{moment}</xmp:CreateDate>\n\
         <xmp:ModifyDate>{moment}</xmp:ModifyDate>\n\
         <pdf:Producer>{PRODUCER}</pdf:Producer>\n\
         </rdf:Description>\n\
         </rdf:RDF>\n\
         </x:xmpmeta>\n\
         <?xpacket end=\"w\"?>",
        atomos_xml::escaped(&information.creator),
    );
    packet.into_bytes()
}
