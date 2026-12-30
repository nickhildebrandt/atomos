// SPDX-License-Identifier: Apache-2.0

//! The semantic view (decision 0315 point 3): a closed vocabulary of
//! properties, each of one class, each with its forms in the standards a
//! file may write it in -- EXIF, XMP, IPTC-IIM, Windows' own EXIF tags, a
//! PNG's text, a JPEG's comment and the container's own parts -- read as
//! one value and written into every form at once.
//!
//! **Classes.** *Descriptive* is what a person says of the picture: its
//! title, description, keywords, rating, copyright, capture time;
//! *technical* what a device or a program recorded of it: the camera,
//! the lens, the exposure, the dimensions, the orientation, the colour
//! space, the software; *personal* what tells of a person: the place in
//! every form, serial numbers, the names of the creator, the owner and the
//! people shown, the identifiers and the edit history that link copies,
//! and a maker note, which atomos cannot read and which may hold serial
//! numbers; *derived* what is a copy of the content -- thumbnails and
//! previews, a Multi-Picture file's further images, a Motion Photo's
//! video -- or another program's instructions for it; *proof* what
//! proves the file's origin, which any change breaks.
//!
//! **Reading** follows the Metadata Working Group's guidelines 2.0,
//! section 4 (as `ExifTool`'s MWG module reads them): an EXIF form first,
//! then IPTC-IIM where it has no digest or one that no longer matches it
//! (a program that knows no XMP changed it since), then XMP, then IIM in
//! any case, then the rest. **Writing** changes every form present, so
//! that no two disagree (MWG 4.3: "a Changer updates all forms originally
//! present"); where none is, it writes XMP and, for a property EXIF
//! defines, EXIF; IIM only where the file already holds IIM.

mod forms;
mod moment;
mod position;

use crate::container::Part;
use crate::exif::Ifd;
use crate::iptc::{self, Tag};
use crate::xmp;

pub use self::moment::{Clock, Moment};
pub use self::position::{Altitude, Angle, Position};

/// The namespace of EXIF's auxiliary schema, which Adobe's software
/// writes the lens and serial numbers in.
pub const AUX: &str = "http://ns.adobe.com/exif/1.0/aux/";

/// The namespace of Microsoft's photo schema, which holds Windows'
/// face regions.
pub const MICROSOFT_PHOTO: &str = "http://ns.microsoft.com/photo/1.2/";

/// The namespace DJI's drones write the place in, beside or instead of
/// EXIF's GPS directory.
pub const DJI: &str = "http://www.dji.com/drone-dji/1.0/";

/// The namespace of Google's camera schema, which names a Motion Photo's
/// video after the picture (`MotionPhoto`, and the older `MicroVideo`).
pub const GOOGLE_CAMERA: &str = "http://ns.google.com/photos/1.0/camera/";

/// The namespace of Google's container schema, whose `Directory` lists the
/// media appended after the picture (Ultra HDR 1.1, Motion Photo 1.0).
pub const GOOGLE_CONTAINER: &str = "http://ns.google.com/photos/1.0/container/";

/// The namespace of Adobe's gain map schema, which says how a gain map
/// appended after the picture is applied (Ultra HDR 1.1).
pub const HDR_GAIN_MAP: &str = "http://ns.adobe.com/hdr-gain-map/1.0/";

/// The class of a property (decision 0315 point 3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Class {
    /// What a person says of the picture.
    Descriptive,
    /// What a device or a program recorded of it.
    Technical,
    /// What tells of a person.
    Personal,
    /// A copy of the content, or another program's instructions for it.
    Derived,
    /// A proof of the file's origin.
    Proof,
}

impl Class {
    /// Every class.
    pub const ALL: [Self; 5] = [
        Self::Descriptive,
        Self::Technical,
        Self::Personal,
        Self::Derived,
        Self::Proof,
    ];

    /// Its name.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Descriptive => "descriptive",
            Self::Technical => "technical",
            Self::Personal => "personal",
            Self::Derived => "derived",
            Self::Proof => "proof",
        }
    }
}

/// A property of the vocabulary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Property {
    /// The picture's title.
    Title,
    /// What the picture shows.
    Description,
    /// Its keywords.
    Keywords,
    /// Its rating, -1 (rejected) to 5.
    Rating,
    /// Its copyright notice.
    Copyright,
    /// When it was taken, with the offset from UTC where known.
    CaptureTime,
    /// When its content was made digital.
    DigitisedTime,
    /// When it was last changed.
    ModifiedTime,
    /// A comment written into the file.
    Comment,
    /// Its creators' names.
    Creator,
    /// Where it was taken: coordinates.
    Position,
    /// The city it shows or was taken in.
    City,
    /// The state or province.
    State,
    /// The country's name.
    Country,
    /// The country's ISO 3166 code.
    CountryCode,
    /// The place within the city.
    Sublocation,
    /// Further descriptions of places: IPTC's locations created and shown.
    PlaceDetails,
    /// The serial numbers of the camera and the lens.
    SerialNumbers,
    /// The camera's owner.
    Owner,
    /// The people shown, and where their faces are.
    People,
    /// Identifiers that tell this file and its copies apart.
    Identifiers,
    /// The edit history, and what the file was made of.
    History,
    /// The camera maker's own notes, which atomos cannot read.
    MakerNote,
    /// The camera's maker.
    CameraMake,
    /// The camera's model.
    CameraModel,
    /// The lens.
    Lens,
    /// The exposure time, in seconds.
    ExposureTime,
    /// The aperture, as an f-number.
    Aperture,
    /// The focal length, in millimetres.
    FocalLength,
    /// The sensitivity, as ISO 12232 gives it.
    Sensitivity,
    /// The width in pixels.
    Width,
    /// The height in pixels.
    Height,
    /// The orientation it is shown in, EXIF's 1 to 8.
    Orientation,
    /// Its colour space or profile.
    ColourSpace,
    /// The program that made or last changed it.
    Software,
    /// Thumbnails and previews: copies of the picture, smaller.
    Thumbnails,
    /// What follows the picture in its file: the further images a
    /// Multi-Picture index names -- a stereo pair's other half, Ultra HDR's
    /// gain map -- and a Motion Photo's video.
    AppendedMedia,
    /// Another program's develop settings, Adobe Camera Raw's.
    DevelopSettings,
    /// A proof of origin: C2PA's manifest.
    Provenance,
}

/// A form a property is written in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Form {
    /// An EXIF entry.
    Exif(Ifd, u16),
    /// Every entry of an EXIF directory.
    Directory(Ifd),
    /// A Windows tag of IFD0, UTF-16.
    Windows(u16),
    /// A top-level XMP property: its namespace and local name.
    Xmp(&'static str, &'static str),
    /// Every top-level XMP property of a namespace whose local name begins
    /// with the text given; of the whole namespace where it is empty.
    XmpPrefix(&'static str, &'static str),
    /// An IPTC-IIM dataset.
    Iim(Tag),
    /// A Photoshop image resource, by its id.
    Resource(u16),
    /// A PNG text chunk, by its keyword.
    Text(&'static str),
    /// A part of the container.
    Part(Part),
}

/// How a property's value is held.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Shape {
    /// One text; a language alternative's default in XMP.
    Text,
    /// Several texts.
    Texts,
    /// A rating.
    Rating,
    /// A moment.
    Moment,
    /// A position.
    Position,
    /// A whole number.
    Number,
    /// A fraction.
    Fraction,
    /// Whatever is there, counted.
    Present,
}

// EXIF's tags (EXIF 3.0, 4.6.4 to 4.6.6) and Microsoft's.
const IMAGE_DESCRIPTION: u16 = 0x010e;
const MAKE: u16 = 0x010f;
const MODEL: u16 = 0x0110;
/// EXIF's `Orientation`, which a transform sets upright.
pub(crate) const ORIENTATION: u16 = 0x0112;
/// EXIF's `Software`, the program that wrote the file.
pub(crate) const SOFTWARE: u16 = 0x0131;
const DATE_TIME: u16 = 0x0132;
const ARTIST: u16 = 0x013b;
const RATING: u16 = 0x4746;
const RATING_PERCENT: u16 = 0x4749;
const COPYRIGHT: u16 = 0x8298;
const EXPOSURE_TIME: u16 = 0x829a;
const F_NUMBER: u16 = 0x829d;
const SENSITIVITY: u16 = 0x8827;
const DATE_TIME_ORIGINAL: u16 = 0x9003;
const DATE_TIME_DIGITISED: u16 = 0x9004;
const OFFSET_TIME: u16 = 0x9010;
const OFFSET_TIME_ORIGINAL: u16 = 0x9011;
const OFFSET_TIME_DIGITISED: u16 = 0x9012;
const FOCAL_LENGTH: u16 = 0x920a;
const USER_COMMENT: u16 = 0x9286;
const SUBSECOND: u16 = 0x9290;
const SUBSECOND_ORIGINAL: u16 = 0x9291;
const SUBSECOND_DIGITISED: u16 = 0x9292;
/// EXIF's `ColorSpace`: 1 sRGB, 0xFFFF uncalibrated.
pub(crate) const COLOUR_SPACE: u16 = 0xa001;
/// EXIF's `PixelXDimension`, the width a transform corrects.
pub(crate) const PIXEL_WIDTH: u16 = 0xa002;
/// EXIF's `PixelYDimension`, the height a transform corrects.
pub(crate) const PIXEL_HEIGHT: u16 = 0xa003;
const UNIQUE_ID: u16 = 0xa420;
const OWNER: u16 = 0xa430;
const BODY_SERIAL: u16 = 0xa431;
const LENS_MODEL: u16 = 0xa434;
const LENS_SERIAL: u16 = 0xa435;
/// EXIF's `InteroperabilityIndex`: R98 sRGB, R03 Adobe RGB.
pub(crate) const INTEROPERABILITY_INDEX: u16 = 0x0001;
const IMAGE_TITLE: u16 = 0xa436;
const PHOTOGRAPHER: u16 = 0xa437;
const IMAGE_EDITOR: u16 = 0xa438;
const WINDOWS_TITLE: u16 = 0x9c9b;
const WINDOWS_COMMENT: u16 = 0x9c9c;
const WINDOWS_AUTHOR: u16 = 0x9c9d;
const WINDOWS_KEYWORDS: u16 = 0x9c9e;

// The GPS directory's tags (EXIF 3.0, 4.6.6).
const GPS_VERSION: u16 = 0x0000;
const GPS_LATITUDE_REFERENCE: u16 = 0x0001;
const GPS_LATITUDE: u16 = 0x0002;
const GPS_LONGITUDE_REFERENCE: u16 = 0x0003;
const GPS_LONGITUDE: u16 = 0x0004;
const GPS_ALTITUDE_REFERENCE: u16 = 0x0005;
const GPS_ALTITUDE: u16 = 0x0006;

/// Photoshop's thumbnail resources, the old and the current.
pub(crate) const THUMBNAIL_RESOURCES: [u16; 2] = [0x0409, 0x040c];

impl Property {
    /// Every property, in the order of the vocabulary.
    pub const ALL: [Self; 39] = [
        Self::Title,
        Self::Description,
        Self::Keywords,
        Self::Rating,
        Self::Copyright,
        Self::CaptureTime,
        Self::DigitisedTime,
        Self::ModifiedTime,
        Self::Comment,
        Self::Creator,
        Self::Position,
        Self::City,
        Self::State,
        Self::Country,
        Self::CountryCode,
        Self::Sublocation,
        Self::PlaceDetails,
        Self::SerialNumbers,
        Self::Owner,
        Self::People,
        Self::Identifiers,
        Self::History,
        Self::MakerNote,
        Self::CameraMake,
        Self::CameraModel,
        Self::Lens,
        Self::ExposureTime,
        Self::Aperture,
        Self::FocalLength,
        Self::Sensitivity,
        Self::Width,
        Self::Height,
        Self::Orientation,
        Self::ColourSpace,
        Self::Software,
        Self::Thumbnails,
        Self::AppendedMedia,
        Self::DevelopSettings,
        Self::Provenance,
    ];

    /// Its class.
    #[must_use]
    pub fn class(self) -> Class {
        match self {
            Self::Title
            | Self::Description
            | Self::Keywords
            | Self::Rating
            | Self::Copyright
            | Self::CaptureTime
            | Self::Comment => Class::Descriptive,
            Self::Creator
            | Self::Position
            | Self::City
            | Self::State
            | Self::Country
            | Self::CountryCode
            | Self::Sublocation
            | Self::PlaceDetails
            | Self::SerialNumbers
            | Self::Owner
            | Self::People
            | Self::Identifiers
            | Self::History
            | Self::MakerNote => Class::Personal,
            Self::DigitisedTime
            | Self::ModifiedTime
            | Self::CameraMake
            | Self::CameraModel
            | Self::Lens
            | Self::ExposureTime
            | Self::Aperture
            | Self::FocalLength
            | Self::Sensitivity
            | Self::Width
            | Self::Height
            | Self::Orientation
            | Self::ColourSpace
            | Self::Software => Class::Technical,
            Self::Thumbnails | Self::AppendedMedia | Self::DevelopSettings => Class::Derived,
            Self::Provenance => Class::Proof,
        }
    }

    /// Its name.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Title => "title",
            Self::Description => "description",
            Self::Keywords => "keywords",
            Self::Rating => "rating",
            Self::Copyright => "copyright",
            Self::CaptureTime => "capture time",
            Self::DigitisedTime => "digitised time",
            Self::ModifiedTime => "modified time",
            Self::Comment => "comment",
            Self::Creator => "creator",
            Self::Position => "position",
            Self::City => "city",
            Self::State => "state",
            Self::Country => "country",
            Self::CountryCode => "country code",
            Self::Sublocation => "sublocation",
            Self::PlaceDetails => "place details",
            Self::SerialNumbers => "serial numbers",
            Self::Owner => "owner",
            Self::People => "people",
            Self::Identifiers => "identifiers",
            Self::History => "history",
            Self::MakerNote => "maker note",
            Self::CameraMake => "camera make",
            Self::CameraModel => "camera model",
            Self::Lens => "lens",
            Self::ExposureTime => "exposure time",
            Self::Aperture => "aperture",
            Self::FocalLength => "focal length",
            Self::Sensitivity => "sensitivity",
            Self::Width => "width",
            Self::Height => "height",
            Self::Orientation => "orientation",
            Self::ColourSpace => "colour space",
            Self::Software => "software",
            Self::Thumbnails => "thumbnails",
            Self::AppendedMedia => "appended media",
            Self::DevelopSettings => "develop settings",
            Self::Provenance => "provenance",
        }
    }

    /// How its value is held.
    pub(crate) fn shape(self) -> Shape {
        match self {
            Self::Title
            | Self::Description
            | Self::Copyright
            | Self::Comment
            | Self::City
            | Self::State
            | Self::Country
            | Self::CountryCode
            | Self::Sublocation
            | Self::Owner
            | Self::CameraMake
            | Self::CameraModel
            | Self::Lens
            | Self::ColourSpace
            | Self::Software => Shape::Text,
            Self::Keywords | Self::Creator | Self::SerialNumbers | Self::Identifiers => {
                Shape::Texts
            }
            Self::Rating => Shape::Rating,
            Self::CaptureTime | Self::DigitisedTime | Self::ModifiedTime => Shape::Moment,
            Self::Position => Shape::Position,
            Self::Sensitivity | Self::Width | Self::Height | Self::Orientation => Shape::Number,
            Self::ExposureTime | Self::Aperture | Self::FocalLength => Shape::Fraction,
            Self::PlaceDetails
            | Self::People
            | Self::History
            | Self::MakerNote
            | Self::Thumbnails
            | Self::AppendedMedia
            | Self::DevelopSettings
            | Self::Provenance => Shape::Present,
        }
    }

    /// Whether a person may edit it ([`crate::edit`]): what describes the
    /// picture and where it was taken, and the orientation, which a turn
    /// without re-encoding changes. The rest is corrected by a transform
    /// or stripped, never typed in.
    #[must_use]
    pub fn is_editable(self) -> bool {
        matches!(
            self,
            Self::Title
                | Self::Description
                | Self::Keywords
                | Self::Rating
                | Self::Copyright
                | Self::CaptureTime
                | Self::Creator
                | Self::Position
                | Self::City
                | Self::State
                | Self::Country
                | Self::CountryCode
                | Self::Sublocation
                | Self::Orientation
        )
    }

    /// Its forms, in the order MWG reads them where it orders them.
    #[must_use]
    #[expect(
        clippy::too_many_lines,
        reason = "one table of the vocabulary's forms, read best whole"
    )]
    pub fn forms(self) -> &'static [Form] {
        use Form::{Directory, Exif, Iim, Part as Region, Resource, Text, Windows, Xmp, XmpPrefix};
        match self {
            Self::Title => &[
                Exif(Ifd::Photo, IMAGE_TITLE),
                Iim(iptc::OBJECT_NAME),
                Xmp(xmp::DC, "title"),
                Windows(WINDOWS_TITLE),
                Text("Title"),
            ],
            Self::Description => &[
                Exif(Ifd::Image, IMAGE_DESCRIPTION),
                Iim(iptc::CAPTION),
                Xmp(xmp::DC, "description"),
                Text("Description"),
            ],
            Self::Keywords => &[
                Iim(iptc::KEYWORDS),
                Xmp(xmp::DC, "subject"),
                Windows(WINDOWS_KEYWORDS),
            ],
            Self::Rating => &[
                Xmp(xmp::XMP, "Rating"),
                Exif(Ifd::Image, RATING),
                Exif(Ifd::Image, RATING_PERCENT),
            ],
            Self::Copyright => &[
                Exif(Ifd::Image, COPYRIGHT),
                Iim(iptc::COPYRIGHT_NOTICE),
                Xmp(xmp::DC, "rights"),
                Text("Copyright"),
            ],
            Self::CaptureTime => &[
                Exif(Ifd::Photo, DATE_TIME_ORIGINAL),
                Iim(iptc::DATE_CREATED),
                Xmp(xmp::PHOTOSHOP, "DateCreated"),
                Xmp(xmp::EXIF, "DateTimeOriginal"),
                Exif(Ifd::Photo, OFFSET_TIME_ORIGINAL),
                Exif(Ifd::Photo, SUBSECOND_ORIGINAL),
                Iim(iptc::TIME_CREATED),
            ],
            Self::DigitisedTime => &[
                Exif(Ifd::Photo, DATE_TIME_DIGITISED),
                Iim(iptc::DIGITAL_CREATION_DATE),
                Xmp(xmp::XMP, "CreateDate"),
                Xmp(xmp::EXIF, "DateTimeDigitized"),
                Exif(Ifd::Photo, OFFSET_TIME_DIGITISED),
                Exif(Ifd::Photo, SUBSECOND_DIGITISED),
                Iim(iptc::DIGITAL_CREATION_TIME),
            ],
            Self::ModifiedTime => &[
                Exif(Ifd::Image, DATE_TIME),
                Xmp(xmp::XMP, "ModifyDate"),
                Exif(Ifd::Photo, OFFSET_TIME),
                Exif(Ifd::Photo, SUBSECOND),
            ],
            Self::Comment => &[
                Region(Part::Comment),
                Exif(Ifd::Photo, USER_COMMENT),
                Windows(WINDOWS_COMMENT),
                Text("Comment"),
            ],
            Self::Creator => &[
                Exif(Ifd::Image, ARTIST),
                Exif(Ifd::Photo, PHOTOGRAPHER),
                Iim(iptc::BYLINE),
                Xmp(xmp::DC, "creator"),
                Windows(WINDOWS_AUTHOR),
                Text("Author"),
            ],
            Self::Position => &[Directory(Ifd::Location), XmpPrefix(xmp::EXIF, "GPS")],
            Self::City => &[Iim(iptc::CITY), Xmp(xmp::PHOTOSHOP, "City")],
            Self::State => &[Iim(iptc::PROVINCE_STATE), Xmp(xmp::PHOTOSHOP, "State")],
            Self::Country => &[Iim(iptc::COUNTRY_NAME), Xmp(xmp::PHOTOSHOP, "Country")],
            Self::CountryCode => &[Iim(iptc::COUNTRY_CODE), Xmp(xmp::IPTC_CORE, "CountryCode")],
            Self::Sublocation => &[Iim(iptc::SUBLOCATION), Xmp(xmp::IPTC_CORE, "Location")],
            Self::PlaceDetails => &[
                Xmp(xmp::IPTC_EXTENSION, "LocationCreated"),
                Xmp(xmp::IPTC_EXTENSION, "LocationShown"),
            ],
            Self::SerialNumbers => &[
                Exif(Ifd::Photo, BODY_SERIAL),
                Exif(Ifd::Photo, LENS_SERIAL),
                Xmp(xmp::EXIF_EX, "BodySerialNumber"),
                Xmp(xmp::EXIF_EX, "LensSerialNumber"),
                Xmp(AUX, "SerialNumber"),
                Xmp(AUX, "LensSerialNumber"),
            ],
            Self::Owner => &[
                Exif(Ifd::Photo, OWNER),
                Xmp(xmp::EXIF_EX, "CameraOwnerName"),
                Xmp(AUX, "OwnerName"),
            ],
            Self::People => &[
                Xmp(xmp::MWG_REGIONS, "Regions"),
                Xmp(MICROSOFT_PHOTO, "RegionInfo"),
                Xmp(xmp::IPTC_EXTENSION, "PersonInImage"),
                Xmp(xmp::IPTC_EXTENSION, "PersonInImageWDetails"),
            ],
            Self::Identifiers => &[
                Exif(Ifd::Photo, UNIQUE_ID),
                Xmp(xmp::XMP_MM, "DocumentID"),
                Xmp(xmp::XMP_MM, "InstanceID"),
                Xmp(xmp::XMP_MM, "OriginalDocumentID"),
                Xmp(xmp::XMP_MM, "DerivedFrom"),
            ],
            Self::History => &[
                Xmp(xmp::XMP_MM, "History"),
                Xmp(xmp::XMP_MM, "Ingredients"),
                Xmp(xmp::XMP_MM, "Pantry"),
                Xmp(xmp::PHOTOSHOP, "DocumentAncestors"),
            ],
            Self::MakerNote => &[Exif(Ifd::Photo, crate::tiff::MAKER_NOTE)],
            Self::CameraMake => &[Exif(Ifd::Image, MAKE), Xmp(xmp::TIFF, "Make")],
            Self::CameraModel => &[Exif(Ifd::Image, MODEL), Xmp(xmp::TIFF, "Model")],
            Self::Lens => &[
                Exif(Ifd::Photo, LENS_MODEL),
                Xmp(xmp::EXIF_EX, "LensModel"),
                Xmp(AUX, "Lens"),
            ],
            Self::ExposureTime => &[
                Exif(Ifd::Photo, EXPOSURE_TIME),
                Xmp(xmp::EXIF, "ExposureTime"),
            ],
            Self::Aperture => &[Exif(Ifd::Photo, F_NUMBER), Xmp(xmp::EXIF, "FNumber")],
            Self::FocalLength => &[
                Exif(Ifd::Photo, FOCAL_LENGTH),
                Xmp(xmp::EXIF, "FocalLength"),
            ],
            Self::Sensitivity => &[
                Exif(Ifd::Photo, SENSITIVITY),
                Xmp(xmp::EXIF_EX, "PhotographicSensitivity"),
                Xmp(xmp::EXIF, "ISOSpeedRatings"),
            ],
            Self::Width => &[
                Exif(Ifd::Photo, PIXEL_WIDTH),
                Xmp(xmp::EXIF, "PixelXDimension"),
                Xmp(xmp::TIFF, "ImageWidth"),
            ],
            Self::Height => &[
                Exif(Ifd::Photo, PIXEL_HEIGHT),
                Xmp(xmp::EXIF, "PixelYDimension"),
                Xmp(xmp::TIFF, "ImageLength"),
            ],
            Self::Orientation => &[Exif(Ifd::Image, ORIENTATION), Xmp(xmp::TIFF, "Orientation")],
            Self::ColourSpace => &[
                Region(Part::Icc),
                Exif(Ifd::Photo, COLOUR_SPACE),
                Exif(Ifd::Interoperability, INTEROPERABILITY_INDEX),
                Xmp(xmp::PHOTOSHOP, "ICCProfile"),
                Xmp(xmp::EXIF, "ColorSpace"),
            ],
            Self::Software => &[Exif(Ifd::Image, SOFTWARE), Xmp(xmp::XMP, "CreatorTool")],
            Self::Thumbnails => &[
                Directory(Ifd::Thumbnail),
                Xmp(xmp::XMP, "Thumbnails"),
                Resource(THUMBNAIL_RESOURCES[0]),
                Resource(THUMBNAIL_RESOURCES[1]),
            ],
            Self::AppendedMedia => &[Region(Part::MultiPicture), Region(Part::Trailer)],
            Self::DevelopSettings => &[XmpPrefix(xmp::CRS, "")],
            Self::Provenance => &[Region(Part::Provenance)],
        }
    }
}

impl Property {
    /// The forms that say more of it than its value -- who the creator is
    /// and how to reach them, who wrote the caption, who owns the rights,
    /// the identifiers and versions that link copies -- which no edit
    /// writes and a strip of its class takes out with it.
    #[must_use]
    pub fn companions(self) -> &'static [Form] {
        use Form::{Exif, Iim, Xmp, XmpPrefix};
        match self {
            Self::Creator => &[
                Exif(Ifd::Photo, IMAGE_EDITOR),
                Xmp(xmp::TIFF, "Artist"),
                Xmp(xmp::IPTC_CORE, "CreatorContactInfo"),
                Xmp(xmp::PHOTOSHOP, "AuthorsPosition"),
                Xmp(xmp::PHOTOSHOP, "CaptionWriter"),
                Xmp(xmp::DC, "contributor"),
                Xmp(xmp::DC, "publisher"),
                Iim(iptc::BYLINE_TITLE),
                Iim(iptc::WRITER_EDITOR),
            ],
            Self::Owner => &[Xmp(xmp::XMP_RIGHTS, "Owner")],
            Self::Identifiers => &[
                Xmp(xmp::EXIF, "ImageUniqueID"),
                Xmp(xmp::XMP_MM, "Manifest"),
            ],
            Self::History => &[
                Xmp(xmp::XMP_MM, "Versions"),
                Xmp(xmp::XMP_MM, "PreservedFileName"),
            ],
            // IIM's content location, its code and its name (IPTC-IIM 4.2,
            // 2:26 and 2:27).
            Self::PlaceDetails => &[
                Iim(Tag {
                    record: 2,
                    number: 26,
                }),
                Iim(Tag {
                    record: 2,
                    number: 27,
                }),
            ],
            Self::Position => &[
                XmpPrefix(DJI, "Gps"),
                Xmp(DJI, "AbsoluteAltitude"),
                Xmp(DJI, "RelativeAltitude"),
            ],
            // What points at the media after the picture, and is untrue
            // without them: Google's Motion Photo and Micro Video fields,
            // the container's directory of items, and the gain map's
            // parameters (Motion Photo 1.0, Ultra HDR 1.1).
            Self::AppendedMedia => &[
                XmpPrefix(GOOGLE_CAMERA, "MotionPhoto"),
                XmpPrefix(GOOGLE_CAMERA, "MicroVideo"),
                Xmp(GOOGLE_CONTAINER, "Directory"),
                XmpPrefix(HDR_GAIN_MAP, ""),
            ],
            _ => &[],
        }
    }
}

/// A property's value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    /// One text.
    Text(String),
    /// Several texts, in order.
    Texts(Vec<String>),
    /// A rating, -1 (rejected) to 5.
    Rating(i8),
    /// A moment.
    Moment(Moment),
    /// A position.
    Position(Position),
    /// A whole number.
    Number(u32),
    /// A fraction: its numerator and denominator.
    Fraction(u32, u32),
    /// What cannot be shown as a value: how many forms of it the file
    /// holds.
    Present(usize),
}

impl Value {
    /// Whether every character of its texts is one XML 1.0 holds
    /// (production 2) -- no C0 control character but a tab, a line feed and
    /// a carriage return, nor U+FFFE or U+FFFF -- as every value read is, so
    /// that it reads back as given and an XMP form holds it.
    pub(crate) fn is_xml_text(&self) -> bool {
        let held = |text: &String| text.chars().all(atomos_xml::holds);
        match self {
            Self::Text(text) => held(text),
            Self::Texts(texts) => texts.iter().all(held),
            _ => true,
        }
    }

    /// Whether it is of the shape `shape` holds.
    pub(crate) fn fits(&self, shape: Shape) -> bool {
        matches!(
            (self, shape),
            (Self::Text(_), Shape::Text)
                | (Self::Texts(_), Shape::Texts)
                | (Self::Rating(-1..=5), Shape::Rating)
                | (Self::Moment(_), Shape::Moment)
                | (Self::Position(_), Shape::Position)
                | (Self::Number(_), Shape::Number)
                | (Self::Fraction(_, _), Shape::Fraction)
        )
    }
}

/// The numerator and denominator of an XMP Rational, `n/d`.
pub(crate) fn xmp_fraction(text: &str) -> Option<(u32, u32)> {
    let (numerator, denominator) = text.trim().split_once('/')?;
    Some((numerator.parse().ok()?, denominator.parse().ok()?))
}

/// The texts several creators are joined into in one EXIF `Artist`, as
/// MWG 2.0 (section 5.12) joins them, and split from.
pub(crate) const CREATOR_SEPARATOR: &str = "; ";

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::{Class, Form, Property, Shape, Value, xmp_fraction};

    /// Verifies: REQ-METADATA-14. Technique: exhaustive. Oracle: specification.
    #[test]
    fn every_property_has_one_class_a_word_and_forms() {
        // The classes as decision 0315 and its brief list their members.
        let expected = [
            (
                Class::Descriptive,
                vec![
                    "title",
                    "description",
                    "keywords",
                    "rating",
                    "copyright",
                    "capture time",
                    "comment",
                ],
            ),
            (
                Class::Personal,
                vec![
                    "creator",
                    "position",
                    "city",
                    "state",
                    "country",
                    "country code",
                    "sublocation",
                    "place details",
                    "serial numbers",
                    "owner",
                    "people",
                    "identifiers",
                    "history",
                    "maker note",
                ],
            ),
            (
                Class::Technical,
                vec![
                    "digitised time",
                    "modified time",
                    "camera make",
                    "camera model",
                    "lens",
                    "exposure time",
                    "aperture",
                    "focal length",
                    "sensitivity",
                    "width",
                    "height",
                    "orientation",
                    "colour space",
                    "software",
                ],
            ),
            (
                Class::Derived,
                vec!["thumbnails", "appended media", "develop settings"],
            ),
            (Class::Proof, vec!["provenance"]),
        ];
        for (class, words) in expected {
            let found: BTreeSet<&str> = Property::ALL
                .iter()
                .filter(|property| property.class() == class)
                .map(|property| property.word())
                .collect();
            assert_eq!(found, words.into_iter().collect(), "{}", class.word());
        }
        let words: BTreeSet<&str> = Property::ALL
            .iter()
            .map(|property| property.word())
            .collect();
        assert_eq!(words.len(), Property::ALL.len());
        for property in Property::ALL {
            assert!(!property.forms().is_empty(), "{}", property.word());
        }
        let classes: Vec<&str> = Class::ALL.iter().map(|class| class.word()).collect();
        assert_eq!(
            classes,
            ["descriptive", "technical", "personal", "derived", "proof"]
        );
    }

    /// Verifies: REQ-METADATA-14. Technique: exhaustive. Oracle: specification.
    #[test]
    fn every_place_form_is_personal() {
        // The brief's list of a place's forms: the GPS directory, XMP's
        // exif:GPS*, photoshop:City/State/Country, Iptc4xmpCore:Location
        // and CountryCode, IIM's city and country, IPTC's locations.
        let place: Vec<Form> = [
            Property::Position,
            Property::City,
            Property::State,
            Property::Country,
            Property::CountryCode,
            Property::Sublocation,
            Property::PlaceDetails,
        ]
        .iter()
        .flat_map(|property| {
            assert_eq!(property.class(), Class::Personal);
            property.forms().iter().copied()
        })
        .collect();
        for wanted in [
            Form::Directory(crate::exif::Ifd::Location),
            Form::XmpPrefix(crate::xmp::EXIF, "GPS"),
            Form::Xmp(crate::xmp::PHOTOSHOP, "City"),
            Form::Xmp(crate::xmp::PHOTOSHOP, "State"),
            Form::Xmp(crate::xmp::PHOTOSHOP, "Country"),
            Form::Xmp(crate::xmp::IPTC_CORE, "Location"),
            Form::Iim(crate::iptc::CITY),
            Form::Iim(crate::iptc::COUNTRY_NAME),
            Form::Xmp(crate::xmp::IPTC_EXTENSION, "LocationCreated"),
        ] {
            assert!(place.contains(&wanted), "{wanted:?}");
        }
    }

    /// Verifies: REQ-METADATA-16. Technique: decision-table. Oracle: specification.
    #[test]
    fn a_value_fits_the_shape_of_its_property_and_no_other() {
        let values = [
            (Value::Text("t".to_owned()), Shape::Text),
            (Value::Texts(Vec::new()), Shape::Texts),
            (Value::Rating(5), Shape::Rating),
            (Value::Number(1), Shape::Number),
            (Value::Fraction(1, 2), Shape::Fraction),
        ];
        for (value, shape) in &values {
            for (_, other) in &values {
                assert_eq!(value.fits(*other), shape == other, "{value:?} {other:?}");
            }
        }
        assert!(!Value::Rating(6).fits(Shape::Rating));
        assert!(Value::Rating(-1).fits(Shape::Rating));
        assert!(!Value::Rating(-2).fits(Shape::Rating));
        assert!(!Value::Present(1).fits(Shape::Present));
        let editable: Vec<&str> = Property::ALL
            .iter()
            .filter(|property| property.is_editable())
            .map(|property| property.word())
            .collect();
        assert_eq!(
            editable,
            [
                "title",
                "description",
                "keywords",
                "rating",
                "copyright",
                "capture time",
                "creator",
                "position",
                "city",
                "state",
                "country",
                "country code",
                "sublocation",
                "orientation"
            ]
        );
    }

    /// Verifies: REQ-METADATA-15. Technique: partition. Oracle: specification.
    #[test]
    fn an_xmp_rational_is_a_numerator_over_a_denominator() {
        assert_eq!(xmp_fraction("1/250"), Some((1, 250)));
        assert_eq!(xmp_fraction(" 28/10 "), Some((28, 10)));
        assert_eq!(xmp_fraction("0.004"), None);
        assert_eq!(xmp_fraction("x/1"), None);
        assert_eq!(xmp_fraction("1/y"), None);
    }
}
