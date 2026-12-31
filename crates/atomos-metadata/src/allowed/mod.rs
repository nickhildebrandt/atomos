// SPDX-License-Identifier: Apache-2.0

//! The allow-list a save wrote a photo's metadata through before decision
//! 0315: [`read`] keeps the entries of [`ALLOWED`] from the EXIF of a JPEG,
//! a PNG or a TIFF, and [`Record::exif`] writes them as a fresh EXIF block,
//! which [`jpeg::with_exif`] and [`png::with_exif`] put into a file in
//! place of every other metadata it carries. Decision 0315 withdraws the
//! allow-list (keep, correct, show): the image editor's Save and Export
//! move onto the engine's [`crate::transform`] and this module goes with
//! them (roadmap M22.264, the brief 04-metadataeditor), its callers until
//! then the Image Viewer's model, the decode helper and its client.
//!
//! The copyright stays public: it is a notice meant to travel with the
//! work. The reader is bounded and fuzzed (`read_picture_metadata`): it
//! reads four directories at known places, each once, so it cannot loop;
//! every offset and count is checked against the bytes; and what it keeps
//! is budgeted by the bytes it takes written, so that a record read always
//! fits a JPEG's `APP1` segment again.

pub mod exif;
pub mod jpeg;
pub mod png;

use self::exif::{Directory, Entry};
use crate::Orientation;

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

#[cfg(test)]
mod tests {
    use super::exif::{Directory, Entry, Kind};
    use super::{Record, read};

    /// Verifies: REQ-METADATA-9. Technique: partition. Oracle: specification.
    #[test]
    fn a_png_s_exif_chunk_is_read_as_its_record() {
        // An eXIf chunk (PNG third edition, 11.3.6.1) holding a little-endian
        // TIFF structure: IFD0 at 8 with Make "Cam" inline (ASCII, four
        // bytes with its zero) and an orientation of 6 (SHORT, one).
        let block = [
            b"II*\0\x08\0\0\0\x02\0".as_slice(),
            &[0x0f, 0x01, 2, 0, 4, 0, 0, 0, b'C', b'a', b'm', 0],
            &[0x12, 0x01, 3, 0, 1, 0, 0, 0, 6, 0, 0, 0],
            &[0; 4],
        ]
        .concat();
        let png = [
            atomos_png::SIGNATURE.to_vec(),
            atomos_png::Header::new(
                1,
                1,
                8,
                atomos_png::ColourType::Grey,
                atomos_png::Interlace::None,
            )
            .expect("a header PNG allows")
            .framed(),
            atomos_png::framed(*b"eXIf", &block).expect("a chunk"),
            atomos_png::framed(*b"IDAT", &[1, 2, 3]).expect("a chunk"),
            atomos_png::framed(*b"IEND", &[]).expect("a chunk"),
        ]
        .concat();
        assert_eq!(
            read(&png),
            Ok(Record {
                orientation: Some(6),
                entries: vec![Entry {
                    directory: Directory::Image,
                    tag: 0x010f,
                    kind: Kind::Ascii,
                    count: 4,
                    value: b"Cam\0".to_vec(),
                }],
                more_images: false,
            })
        );
    }
}
