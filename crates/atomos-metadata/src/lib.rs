// SPDX-License-Identifier: Apache-2.0

//! A picture's metadata: the one reader and writer of it in atomos
//! (decision 0233 as amended 2026-12-24). The orientation a photo is shown
//! in -- by the Image Viewer, by the decode helper's client and by Files's
//! thumbnails -- and the one a save writes are all its
//! [`Record::file_orientation`], so that no two of them turn a photo
//! differently.
//!
//! A leaf, Apache-2.0 as atomos's own code (decision 0103), on the one
//! reader of a PNG's framing alone (decision 0251), so that every app and
//! every confined helper may link it; no app reads another app's model
//! (CONTRIBUTING §5).
//!
//! [`read`] takes the EXIF of a JPEG (its `APP1` segment), a PNG (its
//! `eXIf` chunk) or a TIFF, and keeps only the entries of [`ALLOWED`]: the
//! camera, the lens and the exposure, the dates and their offsets, the
//! resolution, the copyright, the interoperability index that names a
//! DCF camera's colour space -- and, marked as personal, the location
//! (the whole GPS directory), serial numbers, the artist's and the
//! owner's names and the image's unique identifier. The copyright stays
//! public: it is a notice meant to travel with the work, and removing it
//! from a shared copy would take the rights holder's claim off it. What is not on the list never
//! reaches a written file: maker notes, comments, thumbnails and previews,
//! XMP and IPTC, whatever they hold.
//!
//! [`Record::exif`] writes the kept entries as a fresh EXIF block, the
//! personal ones only where the location is kept, with the orientation
//! the pixels have -- upright, 1, for rendered pixels -- and the editor
//! named as the software. [`jpeg::with_exif`] and [`png::with_exif`] put
//! it into a file, in place of every other metadata it carries: into the
//! file an encoder made, and into the original JPEG for the lossless save
//! of a photo only turned or mirrored, whose compressed data stays while
//! its metadata is written fresh like any other's.
//!
//! The reader is bounded and fuzzed (`read_picture_metadata`): it reads
//! four directories at known places, each once, so it cannot loop; every
//! offset and count is checked against the bytes; and what it keeps is
//! budgeted by the bytes it takes written, so that a record read always
//! fits a JPEG's `APP1` segment again.

#![forbid(unsafe_code)]

pub mod exif;
pub mod jpeg;
mod orientation;
pub mod png;

use self::exif::{Directory, Entry};

pub use self::orientation::Orientation;

/// The software a written file names.
pub const SOFTWARE: &str = "atomos Image Viewer";

/// Why metadata could not be read or written.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// The bytes are no JPEG, PNG or TIFF.
    #[error("the file is no JPEG, PNG or TIFF")]
    Container,
    /// The container's structure is broken at a byte.
    #[error("the file's structure is broken at byte {0}")]
    Structure(usize),
    /// The EXIF block is broken at a byte of it.
    #[error("the EXIF metadata is broken at its byte {0}")]
    Exif(usize),
    /// The metadata would not fit its segment.
    #[error("the metadata of {0} bytes does not fit its segment")]
    Size(usize),
}

/// Whether the location and the personal data stay in the metadata a
/// record writes ([`Record::exif`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Location {
    /// They stay: the same photo, saved again.
    Kept,
    /// They are removed: GPS, serial numbers, the owner's name, unique
    /// identifiers. Export's default.
    #[default]
    Removed,
}

/// Whether an entry is personal: removed unless the location is kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Privacy {
    /// Kept in every written file.
    Public,
    /// Kept only where the location is.
    Personal,
}

/// The entries kept, by directory and tag, with whether each is
/// personal. Tags are EXIF 3.0's (CIPA DC-008-2023).
pub const ALLOWED: &[(Directory, u16, Privacy)] = &[
    (Directory::Image, 0x010f, Privacy::Public),   // Make
    (Directory::Image, 0x0110, Privacy::Public),   // Model
    (Directory::Image, 0x011a, Privacy::Public),   // XResolution
    (Directory::Image, 0x011b, Privacy::Public),   // YResolution
    (Directory::Image, 0x0128, Privacy::Public),   // ResolutionUnit
    (Directory::Image, 0x0132, Privacy::Public),   // DateTime
    (Directory::Image, 0x013b, Privacy::Personal), // Artist
    (Directory::Image, 0x8298, Privacy::Public),   // Copyright
    (Directory::Photo, 0x829a, Privacy::Public),   // ExposureTime
    (Directory::Photo, 0x829d, Privacy::Public),   // FNumber
    (Directory::Photo, 0x8822, Privacy::Public),   // ExposureProgram
    (Directory::Photo, 0x8827, Privacy::Public),   // PhotographicSensitivity
    (Directory::Photo, 0x9000, Privacy::Public),   // ExifVersion
    (Directory::Photo, 0x9003, Privacy::Public),   // DateTimeOriginal
    (Directory::Photo, 0x9004, Privacy::Public),   // DateTimeDigitized
    (Directory::Photo, 0x9010, Privacy::Public),   // OffsetTime
    (Directory::Photo, 0x9011, Privacy::Public),   // OffsetTimeOriginal
    (Directory::Photo, 0x9012, Privacy::Public),   // OffsetTimeDigitized
    (Directory::Photo, 0x9201, Privacy::Public),   // ShutterSpeedValue
    (Directory::Photo, 0x9202, Privacy::Public),   // ApertureValue
    (Directory::Photo, 0x9204, Privacy::Public),   // ExposureBiasValue
    (Directory::Photo, 0x9205, Privacy::Public),   // MaxApertureValue
    (Directory::Photo, 0x9207, Privacy::Public),   // MeteringMode
    (Directory::Photo, 0x9208, Privacy::Public),   // LightSource
    (Directory::Photo, 0x9209, Privacy::Public),   // Flash
    (Directory::Photo, 0x920a, Privacy::Public),   // FocalLength
    (Directory::Photo, 0xa001, Privacy::Public),   // ColorSpace
    (Directory::Photo, 0xa402, Privacy::Public),   // ExposureMode
    (Directory::Photo, 0xa403, Privacy::Public),   // WhiteBalance
    (Directory::Photo, 0xa405, Privacy::Public),   // FocalLengthIn35mmFilm
    (Directory::Photo, 0xa406, Privacy::Public),   // SceneCaptureType
    (Directory::Photo, 0xa420, Privacy::Personal), // ImageUniqueID
    (Directory::Photo, 0xa430, Privacy::Personal), // CameraOwnerName
    (Directory::Photo, 0xa431, Privacy::Personal), // BodySerialNumber
    (Directory::Photo, 0xa432, Privacy::Public),   // LensSpecification
    (Directory::Photo, 0xa433, Privacy::Public),   // LensMake
    (Directory::Photo, 0xa434, Privacy::Public),   // LensModel
    (Directory::Photo, 0xa435, Privacy::Personal), // LensSerialNumber
    (Directory::Interoperability, 0x0001, Privacy::Public), // InteroperabilityIndex
    (Directory::Interoperability, 0x0002, Privacy::Public), // InteroperabilityVersion
];

/// Whether an entry of `directory` with `tag` is kept, and how: every
/// entry of the location's directory is personal.
#[must_use]
pub fn privacy(directory: Directory, tag: u16) -> Option<Privacy> {
    if directory == Directory::Location {
        return Some(Privacy::Personal);
    }
    ALLOWED
        .iter()
        .find(|(allowed, allowed_tag, _)| *allowed == directory && *allowed_tag == tag)
        .map(|(_, _, privacy)| *privacy)
}

/// What a container holds besides the photo's pixels: its EXIF block,
/// and whether it carries more images than the photo.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Found<'bytes> {
    /// The EXIF block, where the file has one.
    pub block: Option<&'bytes [u8]>,
    /// Whether the file holds images beside the photo, which no save
    /// keeps.
    pub more_images: bool,
}

/// The allow-listed metadata of a photo.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Record {
    /// The orientation the file asks for, an EXIF value 1 to 8, where it
    /// names a valid one.
    pub orientation: Option<u16>,
    /// The kept entries, by directory and tag.
    pub entries: Vec<Entry>,
    /// Whether the file holds images beside the photo -- a JPEG's
    /// Multi-Picture Format index (CIPA DC-007) or data after its end, as
    /// an HDR gain map or a motion photo's video; a PNG's animation --
    /// which the editor neither shows nor writes, so that a save of the
    /// photo is never without loss.
    /// A TIFF's further pages are not looked for: a TIFF is only
    /// exported, into a new file, never saved over.
    pub more_images: bool,
}

impl Record {
    /// The orientation the file asks for: its valid EXIF value, upright
    /// where it names none. The displayed orientation -- the Image
    /// Viewer's and a thumbnail's -- and the saved one are all this, read
    /// by this one reader (decision 0233), so that a lossless save never
    /// writes a turn the person did not see and a thumbnail never shows
    /// one the viewer does not.
    #[must_use]
    pub fn file_orientation(&self) -> Orientation {
        self.orientation
            .and_then(Orientation::of_exif)
            .unwrap_or_default()
    }

    /// Whether the record holds a location.
    #[must_use]
    pub fn has_location(&self) -> bool {
        self.entries
            .iter()
            .any(|entry| entry.directory == Directory::Location)
    }

    /// The record as a fresh EXIF block, a little-endian TIFF structure:
    /// the personal entries only where `location` keeps them, the
    /// orientation `orientation`, and the editor as the software.
    ///
    /// # Errors
    ///
    /// [`Error::Size`] for entries that would not fit a JPEG's `APP1`
    /// segment, which a record read never holds.
    pub fn exif(&self, location: Location, orientation: u16) -> Result<Vec<u8>, Error> {
        let entries: Vec<&Entry> = self
            .entries
            .iter()
            .filter(|entry| {
                location == Location::Kept
                    || privacy(entry.directory, entry.tag) == Some(Privacy::Public)
            })
            .collect();
        exif::written(&entries, orientation)
    }
}

/// The allow-listed metadata of a JPEG, PNG or TIFF file; an empty record
/// for a file without EXIF.
///
/// # Errors
///
/// [`Error::Container`] for another kind of file, [`Error::Structure`]
/// for a broken one, [`Error::Exif`] for broken EXIF.
pub fn read(input: &[u8]) -> Result<Record, Error> {
    let found = if input.starts_with(&jpeg::START) {
        jpeg::read(input)?
    } else if input.starts_with(&atomos_png::SIGNATURE) {
        png::read(input)?
    } else if input.starts_with(b"II*\0") || input.starts_with(b"MM\0*") {
        Found {
            block: Some(input),
            more_images: false,
        }
    } else {
        return Err(Error::Container);
    };
    let mut record = found
        .block
        .map_or_else(|| Ok(Record::default()), exif::read)?;
    record.more_images = found.more_images;
    Ok(record)
}

/// The metadata a picture is shown by: [`read`]'s record, and an empty one
/// -- upright, nothing kept -- where the file's metadata does not read, for
/// the pixels decide whether it is a picture at all. The decode helper and
/// Files's thumbnailer both take a picture's record by this one function, so
/// that neither turns a photo the other does not.
#[must_use]
pub fn shown(input: &[u8]) -> Record {
    read(input).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::{Orientation, Record, shown};

    #[test]
    fn metadata_that_does_not_read_shows_a_picture_upright() {
        // A TIFF header naming an orientation of 6, then the same header
        // with its first directory beyond the bytes.
        let turned = [
            b'M', b'M', 0, 42, 0, 0, 0, 8, 0, 1, 0x01, 0x12, 0, 3, 0, 0, 0, 1, 0, 6, 0, 0, 0, 0, 0,
            0,
        ];
        assert_eq!(
            shown(&turned).file_orientation(),
            Orientation::of_exif(6).expect("a valid value")
        );
        let mut beyond = turned;
        beyond[7] = 0xff;
        assert_eq!(shown(&beyond), Record::default());
        assert_eq!(shown(b"GIF89a"), Record::default());
    }
}
