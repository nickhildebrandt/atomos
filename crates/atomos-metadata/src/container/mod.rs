// SPDX-License-Identifier: Apache-2.0

//! The lossless container layer (decision 0315 point 3): a file read into
//! an ordered list of regions, and a plan of regions written into bytes
//! with the inverse delta that rebuilds the file it was planned from.
//!
//! A region is one of three things: the *content* -- a JPEG's frame,
//! tables, scans and entropy-coded data, a PNG's critical chunks and the
//! ancillary ones a decoder reads, a TIFF's strips and tiles -- which the
//! engine never interprets and keeps byte for byte; a *metadata block* --
//! EXIF, XMP and Extended XMP, Photoshop's resources with IPTC, an ICC
//! profile, a PNG's text, a JPEG's comment -- which the native models read;
//! or a *preserved structure* -- the framing, an application segment or an
//! ancillary chunk the engine does not know, a Multi-Picture Format index,
//! C2PA's JUMBF boxes, the data after the end -- which is carried as it
//! is. The regions of a file, joined in order, are the file
//! ([`Layout::read`]).
//!
//! Inside the engine, a plan is a list of items: a range of the input
//! kept, or bytes written anew (`Item`). `write` lays them one after another and gives the
//! [`delta::Delta`] that rebuilds the input from what it wrote: every kept range
//! is a copy from the written bytes, and everything else the input held
//! is a literal, so that the delta is the size of the metadata that
//! changed. What the writer emits is the plan's items and nothing else:
//! no byte of the input reaches the output unless an item keeps it, which
//! is how a stripped value leaves nothing behind (REQ-METADATA-17).
//!
//! The framings of JPEG and TIFF live here, since no other part of atomos
//! reads them ([`jpeg`], and [`crate::tiff`] for the structure TIFF and
//! EXIF share); a PNG's framing is `atomos-png`'s, the one reader of it
//! (decision 0251), and [`png`] reads which chunks there are.

pub mod delta;
pub mod jpeg;
pub mod png;

use std::ops::Range;

atomos_error::error! {
    /// Why a file could not be read into regions, or a plan written.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// The bytes are no JPEG, PNG or TIFF.
        #[error("the file is no JPEG, PNG or TIFF")]
        Format,
        /// The container's framing breaks at a byte.
        #[error("the file's framing is broken at its byte {0}")]
        Framing(usize),
        /// A block too large for the segments or chunks its standard frames it
        /// in.
        #[error("a metadata block of {0} bytes is larger than its framing holds")]
        Size(usize),
        /// A kept range outside the input.
        #[error("the plan keeps bytes {0:?}, which the input does not hold")]
        Range(Range<usize>),
        /// A Multi-Picture Format index whose image cannot be found again
        /// where the writer put it.
        #[error(
            "the Multi-Picture Format index names an image at byte {0}, which the plan does not keep"
        )]
        Picture(usize),
        /// The TIFF structure of a TIFF file.
        #[error("the TIFF file's structure")]
        Tiff(#[source] crate::tiff::Error),
    }
}

/// The formats the container layer reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Format {
    /// JPEG (ITU-T T.81) with its application segments (JFIF, EXIF 3.0).
    Jpeg,
    /// PNG (W3C, third edition).
    Png,
    /// TIFF (6.0, Adobe).
    Tiff,
}

impl Format {
    /// The format `input` begins as, by its signature.
    #[must_use]
    pub fn of(input: &[u8]) -> Option<Self> {
        if input.starts_with(&jpeg::START) {
            Some(Self::Jpeg)
        } else if input.starts_with(&atomos_png::SIGNATURE) {
            Some(Self::Png)
        } else if crate::tiff::order(input).is_some() {
            Some(Self::Tiff)
        } else {
            None
        }
    }

    /// Its name, as the standards write it.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Jpeg => "JPEG",
            Self::Png => "PNG",
            Self::Tiff => "TIFF",
        }
    }
}

/// What a region of a file is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Part {
    /// Content: what a decoder reads, never interpreted here.
    Content,
    /// An EXIF block: a JPEG's `APP1` `Exif`, a PNG's `eXIf`.
    Exif,
    /// A standard XMP packet: a JPEG's `APP1` of Adobe's namespace, a PNG's
    /// `iTXt` keyed `XML:com.adobe.xmp`.
    Xmp,
    /// A chunk of an Extended XMP (XMP Part 3, 1.1.3.1).
    ExtendedXmp,
    /// Photoshop's image resources, `APP13`, which hold IPTC-IIM and its
    /// digest.
    Resources,
    /// A chunk of an ICC profile: a JPEG's `APP2` `ICC_PROFILE`, a PNG's
    /// `iCCP`.
    Icc,
    /// A PNG's text: `tEXt`, `zTXt` and every `iTXt` but XMP's.
    Text,
    /// A JPEG's comment, `COM`.
    Comment,
    /// The framing: a JPEG's start and end markers, a PNG's signature and
    /// `IEND`, a TIFF's header.
    Framing,
    /// A JPEG application segment the engine does not read, JFIF's among
    /// them.
    Application,
    /// A PNG ancillary chunk the engine does not read.
    Ancillary,
    /// A JPEG's Multi-Picture Format index (CIPA DC-007), `APP2` `MPF`.
    MultiPicture,
    /// C2PA's JUMBF boxes: a JPEG's `APP11`, a PNG's `caBX`.
    Provenance,
    /// The data after a JPEG's end marker or a PNG's `IEND`: further
    /// images, a Motion Photo's video, padding.
    Trailer,
    /// A TIFF's directories and their values, which its writer lays anew.
    Directories,
}

/// The three things a region can be.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Role {
    /// Content, never interpreted.
    Content,
    /// A metadata block a native model reads.
    Block,
    /// A structure carried as it is.
    Preserved,
}

impl Part {
    /// What the part is.
    #[must_use]
    pub fn role(self) -> Role {
        match self {
            Self::Content => Role::Content,
            Self::Exif
            | Self::Xmp
            | Self::ExtendedXmp
            | Self::Resources
            | Self::Icc
            | Self::Text
            | Self::Comment => Role::Block,
            Self::Framing
            | Self::Application
            | Self::Ancillary
            | Self::MultiPicture
            | Self::Provenance
            | Self::Trailer
            | Self::Directories => Role::Preserved,
        }
    }

    /// Its name in a sentence.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Content => "content",
            Self::Exif => "EXIF",
            Self::Xmp => "XMP",
            Self::ExtendedXmp => "Extended XMP",
            Self::Resources => "Photoshop's image resources",
            Self::Icc => "ICC profile",
            Self::Text => "text",
            Self::Comment => "comment",
            Self::Framing => "framing",
            Self::Application => "application segment",
            Self::Ancillary => "ancillary chunk",
            Self::MultiPicture => "Multi-Picture Format index",
            Self::Provenance => "C2PA provenance",
            Self::Trailer => "data after the end",
            Self::Directories => "TIFF directories",
        }
    }
}

/// A region: what it is, and where it lies in the file.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Region {
    /// What it is.
    pub part: Part,
    /// Its bytes' range in the file.
    pub range: Range<usize>,
}

/// A file's regions, in order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Layout {
    /// The file's format.
    pub format: Format,
    /// Its regions: joined in order, the file.
    pub regions: Vec<Region>,
}

impl Layout {
    /// The regions of `input`.
    ///
    /// # Errors
    ///
    /// [`Error::Format`] for another kind of file, [`Error::Framing`] for
    /// a broken JPEG or PNG, [`Error::Tiff`] for a broken TIFF.
    pub fn read(input: &[u8]) -> Result<Self, Error> {
        let format = Format::of(input).ok_or(Error::Format)?;
        let regions = match format {
            Format::Jpeg => jpeg::regions(input)?,
            Format::Png => png::regions(input)?,
            Format::Tiff => tiff_regions(input)?,
        };
        Ok(Self { format, regions })
    }

    /// Its regions of `part`, in order.
    pub fn all(&self, part: Part) -> impl Iterator<Item = &Region> {
        self.regions
            .iter()
            .filter(move |region| region.part == part)
    }
}

/// A TIFF's regions: its header, its strips and tiles as content, and the
/// directories and values between and around them.
///
/// # Errors
///
/// [`Error::Tiff`] for a structure that does not read.
fn tiff_regions(input: &[u8]) -> Result<Vec<Region>, Error> {
    let structure = crate::tiff::read(input).map_err(Error::Tiff)?;
    let mut pieces: Vec<Range<usize>> = Vec::new();
    let mut directories: Vec<&crate::tiff::Directory> = structure.chain.iter().collect();
    while let Some(directory) = directories.pop() {
        for found in &directory.pieces {
            pieces.extend(
                found
                    .ranges
                    .iter()
                    .filter(|range| !range.is_empty())
                    .cloned(),
            );
        }
        for pointer in &directory.pointers {
            directories.extend(&pointer.directories);
        }
    }
    pieces.sort_by_key(|range| (range.start, range.end));
    let mut regions = vec![Region {
        part: Part::Framing,
        range: 0..8,
    }];
    let mut at = 8;
    for piece in pieces {
        // Pieces that overlap one another, or the header, are content as
        // far as they reach past what is laid already.
        let start = piece.start.max(at);
        if piece.end <= start {
            continue;
        }
        if start > at {
            regions.push(Region {
                part: Part::Directories,
                range: at..start,
            });
        }
        regions.push(Region {
            part: Part::Content,
            range: start..piece.end,
        });
        at = piece.end;
    }
    if at < input.len() {
        regions.push(Region {
            part: Part::Directories,
            range: at..input.len(),
        });
    }
    Ok(regions)
}

/// An item of a plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Item {
    /// A range of the input, kept byte for byte.
    Kept(Range<usize>),
    /// Bytes written anew: framed segments or chunks.
    Written(Vec<u8>),
}

/// A plan written: its bytes and the delta that rebuilds the input from
/// them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Written {
    /// The bytes written.
    pub bytes: Vec<u8>,
    /// The inverse delta: applied to `bytes`, the input.
    pub inverse: delta::Delta,
}

/// `items` written one after another, and the inverse delta that rebuilds
/// `input`.
///
/// # Errors
///
/// [`Error::Range`] for a kept range `input` does not hold.
pub(crate) fn write(input: &[u8], items: &[Item]) -> Result<Written, Error> {
    let mut bytes = Vec::with_capacity(input.len());
    let mut copies = Vec::new();
    for item in items {
        match item {
            Item::Kept(range) => {
                let kept = input
                    .get(range.clone())
                    .ok_or_else(|| Error::Range(range.clone()))?;
                copies.push((range.clone(), bytes.len()));
                bytes.extend_from_slice(kept);
            }
            Item::Written(written) => bytes.extend_from_slice(written),
        }
    }
    let inverse = delta::Delta::of(input, &copies);
    Ok(Written { bytes, inverse })
}

#[cfg(test)]
mod tests {
    use super::{Error, Format, Item, Layout, Part, Region, Role, write};

    /// Verifies: REQ-METADATA-1. Technique: partition. Oracle: specification.
    #[test]
    fn a_format_is_known_by_its_signature() {
        assert_eq!(Format::of(&[0xff, 0xd8, 0xff]), Some(Format::Jpeg));
        assert_eq!(Format::of(&atomos_png::SIGNATURE), Some(Format::Png));
        assert_eq!(Format::of(b"II*\0"), Some(Format::Tiff));
        assert_eq!(Format::of(b"MM\0*"), Some(Format::Tiff));
        assert_eq!(Format::of(b"GIF89a"), None);
        assert_eq!(Layout::read(b"GIF89a"), Err(Error::Format));
        let words: Vec<&str> = [Format::Jpeg, Format::Png, Format::Tiff]
            .iter()
            .map(|format| format.word())
            .collect();
        assert_eq!(words, ["JPEG", "PNG", "TIFF"]);
    }

    /// Verifies: REQ-METADATA-1. Technique: exhaustive. Oracle: specification.
    #[test]
    fn every_part_is_content_a_block_or_preserved_and_has_its_word() {
        let parts = [
            (Part::Content, Role::Content, "content"),
            (Part::Exif, Role::Block, "EXIF"),
            (Part::Xmp, Role::Block, "XMP"),
            (Part::ExtendedXmp, Role::Block, "Extended XMP"),
            (Part::Resources, Role::Block, "Photoshop's image resources"),
            (Part::Icc, Role::Block, "ICC profile"),
            (Part::Text, Role::Block, "text"),
            (Part::Comment, Role::Block, "comment"),
            (Part::Framing, Role::Preserved, "framing"),
            (Part::Application, Role::Preserved, "application segment"),
            (Part::Ancillary, Role::Preserved, "ancillary chunk"),
            (
                Part::MultiPicture,
                Role::Preserved,
                "Multi-Picture Format index",
            ),
            (Part::Provenance, Role::Preserved, "C2PA provenance"),
            (Part::Trailer, Role::Preserved, "data after the end"),
            (Part::Directories, Role::Preserved, "TIFF directories"),
        ];
        for (part, role, word) in parts {
            assert_eq!((part.role(), part.word()), (role, word));
        }
    }

    /// Verifies: REQ-METADATA-2. Technique: partition. Oracle: relation.
    #[test]
    fn a_plan_of_kept_and_written_items_is_laid_in_order_and_undone_by_its_delta() {
        let input = b"0123456789";
        let items = [
            Item::Kept(0..2),
            Item::Written(b"new".to_vec()),
            Item::Kept(6..10),
        ];
        let written = write(input, &items).expect("written");
        assert_eq!(written.bytes, b"01new6789");
        assert_eq!(
            written.inverse.applied(&written.bytes).expect("applied"),
            input
        );
        assert_eq!(write(input, &[Item::Kept(4..11)]), Err(Error::Range(4..11)));
    }

    /// Verifies: REQ-METADATA-21. Technique: partition. Oracle: specification.
    #[test]
    fn a_tiff_s_regions_are_its_header_its_directories_and_its_strips() {
        // IFD0 at 8 with one strip at 38 of 4 bytes, then 3 bytes more.
        let tiff = [
            b"II*\0\x08\0\0\0\x02\0".as_slice(),
            &[0x11, 0x01, 4, 0, 1, 0, 0, 0, 38, 0, 0, 0],
            &[0x17, 0x01, 4, 0, 1, 0, 0, 0, 4, 0, 0, 0],
            &[0; 4],
            b"DATAxyz",
        ]
        .concat();
        let layout = Layout::read(&tiff).expect("a TIFF");
        assert_eq!(layout.format, Format::Tiff);
        assert_eq!(
            layout.regions,
            vec![
                Region {
                    part: Part::Framing,
                    range: 0..8
                },
                Region {
                    part: Part::Directories,
                    range: 8..38
                },
                Region {
                    part: Part::Content,
                    range: 38..42
                },
                Region {
                    part: Part::Directories,
                    range: 42..45
                },
            ]
        );
        assert_eq!(layout.all(Part::Content).count(), 1);
        assert!(matches!(Layout::read(b"II*\0\x08\0"), Err(Error::Tiff(_))));
    }

    /// Verifies: REQ-METADATA-21. Technique: boundary. Oracle: specification.
    #[test]
    fn overlapping_strips_are_content_once() {
        // Two strips over the same four bytes, one of none, and one that
        // ends where the file does.
        let tiff = [
            b"II*\0\x08\0\0\0\x02\0".as_slice(),
            &[0x11, 0x01, 3, 0, 3, 0, 0, 0],
            &[38, 0, 0, 0],
            &[0x17, 0x01, 3, 0, 3, 0, 0, 0],
            &[44, 0, 0, 0],
            &[0; 4],
            &[50, 0, 50, 0, 52, 0],
            &[4, 0, 4, 0, 0, 0],
            b"WXYZ",
        ]
        .concat();
        let layout = Layout::read(&tiff).expect("a TIFF");
        let content: Vec<_> = layout
            .all(Part::Content)
            .map(|region| region.range.clone())
            .collect();
        assert_eq!(content, vec![50..54]);
        let joined: usize = layout.regions.iter().map(|region| region.range.len()).sum();
        assert_eq!(joined, tiff.len());
    }

    /// Verifies: REQ-METADATA-21. Technique: partition. Oracle: specification.
    #[test]
    fn a_sub_directory_s_strips_are_content_and_strips_end_to_end_are_two_regions() {
        // IFD0 at 8: StripOffsets LONG [88, 92] at 50, StripByteCounts
        // SHORT [4, 4] inline, and SubIFDs (TIFF Technical Note 1) to 58,
        // a reduced image whose one strip is 2 bytes at 100.
        let tiff = [
            b"II*\0\x08\0\0\0\x03\0".as_slice(),
            &[0x11, 0x01, 4, 0, 2, 0, 0, 0, 50, 0, 0, 0],
            &[0x17, 0x01, 3, 0, 2, 0, 0, 0, 4, 0, 4, 0],
            &[0x4a, 0x01, 4, 0, 1, 0, 0, 0, 58, 0, 0, 0],
            &[0; 4],
            &[88, 0, 0, 0, 92, 0, 0, 0],
            &[2, 0],
            &[0x11, 0x01, 4, 0, 1, 0, 0, 0, 100, 0, 0, 0],
            &[0x17, 0x01, 4, 0, 1, 0, 0, 0, 2, 0, 0, 0],
            &[0; 4],
            b"ABCDEFGH",
            &[0; 4],
            b"ij",
        ]
        .concat();
        let region = |part: Part, range: std::ops::Range<usize>| Region { part, range };
        assert_eq!(
            Layout::read(&tiff).map(|layout| layout.regions),
            Ok(vec![
                region(Part::Framing, 0..8),
                region(Part::Directories, 8..88),
                region(Part::Content, 88..92),
                region(Part::Content, 92..96),
                region(Part::Directories, 96..100),
                region(Part::Content, 100..102),
            ])
        );
    }
}
