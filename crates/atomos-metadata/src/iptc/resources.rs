// SPDX-License-Identifier: Apache-2.0

//! Photoshop's image resource blocks: the section a JPEG's `APP13`
//! carries after `Photoshop 3.0\0` (the container layer frames the segment
//! and joins its parts), which holds the IIM stream in resource 0x0404 and
//! its MD5 digest in resource 0x0425.
//!
//! A block (the Photoshop File Format specification, "Image Resource
//! Blocks") is a four-byte signature, a two-byte big-endian id, a Pascal
//! string name -- its count byte and letters padded to an even size -- a
//! four-byte big-endian size, and the data padded to an even size. Its
//! signature is `8BIM`, or one of those other writers use and `ExifTool`
//! reads (`PHUT`, `AgHg`, `DCSR`, `MeSa`), kept as it is. A pad byte read
//! is not kept, and is written as zero; the last block's data pad, which
//! some writers leave out, may be missing. Zero bytes after the last block
//! are kept as their count.
//!
//! The digest ties the IIM to the XMP: a reader knows the IIM is in step
//! with the XMP where resource 0x0425 is the MD5 of resource 0x0404's data
//! (the Metadata Working Group's Guidelines 2.0, section 4.2.3), so that a
//! writer of the IIM writes its digest anew each time.

use atomos_cryptography::digest::Checksum;

use super::Error;

/// The id of the resource that holds the IIM stream (1028).
pub const IPTC: u16 = 0x0404;

/// The id of the resource that holds the MD5 digest of the IIM stream's
/// bytes (1061).
pub const IPTC_DIGEST: u16 = 0x0425;

/// Whether `block` shows the content, so that a strip keeps it as it keeps
/// an ICC profile: Photoshop's own (signature `8BIM`), of an id the
/// Photoshop File Formats Specification gives such a resource and of the
/// length it gives it -- the resolution (1005) of 16 bytes, the ICC
/// profile (1039) of the size its own header says (ICC.1, 7.2.2), the
/// count of an indexed table's colours (1046) and its transparent colour's
/// index (1047) of 2 bytes each, the pixels' aspect ratio (1064) of 12, a
/// version and a double. Every other resource no model reads -- Photoshop's
/// copies of EXIF (1058, 1059) and XMP (1060), a URL (1035), the slices that
/// name the document (1050), the path a document was saved to (1086), one
/// of the ids above but of another length -- may hold anything, so a strip
/// takes it out and a record names it until then.
#[must_use]
pub fn shows_the_content(block: &Block) -> bool {
    let length = block.data.len();
    block.signature == PHOTOSHOP
        && match block.id {
            0x03ed => length == 16,
            0x040f => {
                let size = block.data.get(..4).and_then(|size| size.try_into().ok());
                length >= ICC_HEADER && size.map(u32::from_be_bytes) == u32::try_from(length).ok()
            }
            0x0416 | 0x0417 => length == 2,
            0x0428 => length == 12,
            _ => false,
        }
}

/// The bytes of an ICC profile's header (ICC.1, 7.2).
const ICC_HEADER: usize = 128;

/// The bytes of a thumbnail resource (1033, 1036) before its image (the
/// Photoshop File Formats Specification, "Thumbnail resource format": its
/// format, its width, height and bytes per row, its total size and size
/// after compression, its bits per pixel and its planes).
const THUMBNAIL_HEADER: usize = 28;

/// A thumbnail resource's formats: raw pixels (`kRawRGB`) and a JFIF image
/// (`kJpegRGB`).
const THUMBNAIL_RAW: u32 = 0;
const THUMBNAIL_JPEG: u32 = 1;

/// The header of a thumbnail resource of `format`, of `width` by `height`
/// pixels, whose image is `compressed` bytes: every other field derived
/// from them -- a row's bytes of 24-bit pixels padded to four, the whole's,
/// 24 bits per pixel in one plane -- so that none holds a byte of its own;
/// none where a size exceeds its four bytes.
fn thumbnail_header(format: u32, width: u32, height: u32, compressed: usize) -> Option<Vec<u8>> {
    let row = (u64::from(width) * 24).div_ceil(32) * 4;
    let whole = u32::try_from(row.checked_mul(u64::from(height))?).ok()?;
    let row = u32::try_from(row).ok()?;
    let compressed = u32::try_from(compressed).ok()?;
    let mut header = Vec::with_capacity(THUMBNAIL_HEADER);
    for field in [format, width, height, row, whole, compressed] {
        header.extend_from_slice(&field.to_be_bytes());
    }
    header.extend_from_slice(&[0, 24, 0, 1]);
    Some(header)
}

/// The JPEG of a thumbnail resource's `data`, where its format says it
/// holds one.
#[must_use]
pub fn thumbnail(data: &[u8]) -> Option<&[u8]> {
    (data.get(..4)? == THUMBNAIL_JPEG.to_be_bytes())
        .then(|| data.get(THUMBNAIL_HEADER..))
        .flatten()
}

/// Whether a thumbnail resource's `data` is raw pixels and nothing else:
/// of the raw format, its header the one its width and height make, and
/// as many bytes of pixels as that header says.
#[must_use]
pub fn is_raw_thumbnail(data: &[u8]) -> bool {
    let field = |at: usize| {
        data.get(at..at + 4)
            .and_then(|bytes| bytes.try_into().ok())
            .map(u32::from_be_bytes)
    };
    let (Some(width), Some(height)) = (field(4), field(8)) else {
        return false;
    };
    let pixels = data.len().saturating_sub(THUMBNAIL_HEADER);
    thumbnail_header(THUMBNAIL_RAW, width, height, pixels)
        .is_some_and(|header| data.starts_with(&header) && field(16) == u32::try_from(pixels).ok())
}

/// A thumbnail resource of the JPEG `jpeg`, of `width` by `height` pixels,
/// written anew: its header derived from them alone; none where its size
/// exceeds the header's four bytes.
#[must_use]
pub(crate) fn jpeg_thumbnail(jpeg: &[u8], width: u16, height: u16) -> Option<Vec<u8>> {
    let mut data = thumbnail_header(THUMBNAIL_JPEG, width.into(), height.into(), jpeg.len())?;
    data.extend_from_slice(jpeg);
    Some(data)
}

/// Photoshop's own signature, of the blocks whose ids this module reads.
pub const PHOTOSHOP: [u8; 4] = *b"8BIM";

/// Every signature a block is read with: Photoshop's, and those other
/// writers use (`ExifTool`'s Photoshop module reads the same).
pub const SIGNATURES: [[u8; 4]; 5] = [PHOTOSHOP, *b"PHUT", *b"AgHg", *b"DCSR", *b"MeSa"];

/// One image resource block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Block {
    /// Its signature, one of [`SIGNATURES`].
    pub signature: [u8; 4],
    /// Its id.
    pub id: u16,
    /// Its name's bytes, without the count and the pad; most often none.
    pub name: Vec<u8>,
    /// Its data, without the pad.
    pub data: Vec<u8>,
}

/// A section of image resource blocks, in the order they were written.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Section {
    /// The blocks, in order.
    pub blocks: Vec<Block>,
    /// How many zero bytes follow the last block.
    pub padding: usize,
}

/// The section `input` holds.
///
/// # Errors
///
/// [`Error::Signature`] for a block whose signature is none of
/// [`SIGNATURES`], [`Error::Resource`] for a block that runs past the end.
pub fn read(input: &[u8]) -> Result<Section, Error> {
    let mut blocks = Vec::new();
    let mut at = 0;
    while let Some(rest) = input.get(at..).filter(|rest| !rest.is_empty()) {
        if rest.iter().all(|byte| *byte == 0) {
            return Ok(Section {
                blocks,
                padding: rest.len(),
            });
        }
        let (block, next) = block(input, at)?;
        blocks.push(block);
        at = next;
    }
    Ok(Section { blocks, padding: 0 })
}

/// The block at `at`, and the offset after it.
fn block(input: &[u8], at: usize) -> Result<(Block, usize), Error> {
    let cut = Error::Resource { at };
    let Some(&[first, second, third, fourth, high, low, count]) =
        input.get(at..at.saturating_add(7))
    else {
        return Err(cut);
    };
    let signature = [first, second, third, fourth];
    if !SIGNATURES.contains(&signature) {
        return Err(Error::Signature { at });
    }
    let name_start = at.saturating_add(7);
    let name_end = name_start.saturating_add(usize::from(count));
    let name = input.get(name_start..name_end).ok_or_else(|| cut.clone())?;
    // The count byte and the name together padded to an even size.
    let size_start = name_end.saturating_add(usize::from(count % 2 == 0));
    let data_start = size_start.saturating_add(4);
    let Some(&[size_first, size_second, size_third, size_fourth]) =
        input.get(size_start..data_start)
    else {
        return Err(cut);
    };
    let size = u32::from_be_bytes([size_first, size_second, size_third, size_fourth]);
    let data_end = data_start.saturating_add(usize::try_from(size).unwrap_or(usize::MAX));
    let data = input.get(data_start..data_end).ok_or(cut)?;
    let next = data_end.saturating_add(data.len() % 2).min(input.len());
    let block = Block {
        signature,
        id: u16::from_be_bytes([high, low]),
        name: name.to_vec(),
        data: data.to_vec(),
    };
    Ok((block, next))
}

/// The MD5 digest of `iim`, as resource 0x0425 holds it.
///
/// # Errors
///
/// [`Error::Digest`] where the cryptography library refuses MD5.
pub fn digest(iim: &[u8]) -> Result<[u8; 16], Error> {
    let computed = Checksum::Md5.of(iim);
    let computed = computed.map_err(|refused| Error::Digest(atomos_error::said(&refused)))?;
    let mut digest = [0; 16];
    for (to, from) in digest.iter_mut().zip(computed) {
        *to = from;
    }
    Ok(digest)
}

impl Section {
    /// The section's bytes: each block with its name and data padded to
    /// an even size by a zero byte, then the padding.
    ///
    /// # Errors
    ///
    /// [`Error::Name`] for a name past 255 bytes, [`Error::Size`] for data
    /// past what four bytes count.
    pub(crate) fn written(&self) -> Result<Vec<u8>, Error> {
        let mut written = Vec::new();
        for block in &self.blocks {
            let length = block.name.len();
            let count = u8::try_from(length).map_err(|_| Error::Name {
                id: block.id,
                length,
            })?;
            let size = u32::try_from(block.data.len()).map_err(|_| Error::Size { id: block.id })?;
            written.extend_from_slice(&block.signature);
            written.extend_from_slice(&block.id.to_be_bytes());
            written.push(count);
            written.extend_from_slice(&block.name);
            if count % 2 == 0 {
                written.push(0);
            }
            written.extend_from_slice(&size.to_be_bytes());
            written.extend_from_slice(&block.data);
            if size % 2 == 1 {
                written.push(0);
            }
        }
        written.resize(written.len().saturating_add(self.padding), 0);
        Ok(written)
    }

    /// The first Photoshop block of `id`.
    fn find(&self, id: u16) -> Option<&Block> {
        self.blocks
            .iter()
            .find(|block| block.signature == PHOTOSHOP && block.id == id)
    }

    /// The IIM stream's bytes, the data of the first Photoshop block of
    /// [`IPTC`]; `None` where there is none.
    #[must_use]
    pub fn iim(&self) -> Option<&[u8]> {
        self.find(IPTC).map(|block| block.data.as_slice())
    }

    /// Sets the IIM stream to `iim` and its digest to the MD5 of it: the
    /// data of the first Photoshop block of [`IPTC`] and of
    /// [`IPTC_DIGEST`], each added with no name before the first
    /// Photoshop block of a higher id (Photoshop writes them in ascending
    /// order), or last, where missing. Every other block is kept as it
    /// is, where it is.
    ///
    /// # Errors
    ///
    /// [`Error::Digest`] where the cryptography library refuses MD5; the
    /// section is then left as it was.
    pub(crate) fn set_iim(&mut self, iim: &[u8]) -> Result<(), Error> {
        let digest = digest(iim)?;
        self.put(IPTC, iim.to_vec());
        self.put(IPTC_DIGEST, digest.to_vec());
        Ok(())
    }

    /// Sets the data of the first Photoshop block of `id`, adding it in
    /// the order of ids where missing.
    fn put(&mut self, id: u16, data: Vec<u8>) {
        if let Some(block) = self
            .blocks
            .iter_mut()
            .find(|block| block.signature == PHOTOSHOP && block.id == id)
        {
            block.data = data;
            return;
        }
        let place = self
            .blocks
            .iter()
            .position(|block| block.signature == PHOTOSHOP && block.id > id)
            .unwrap_or(self.blocks.len());
        let block = Block {
            signature: PHOTOSHOP,
            id,
            name: Vec::new(),
            data,
        };
        self.blocks.insert(place, block);
    }

    /// Whether the digest present is the MD5 of the IIM present (of no
    /// bytes where no IIM is): `None` where there is no digest.
    ///
    /// # Errors
    ///
    /// [`Error::Digest`] where the cryptography library refuses MD5.
    pub fn digest_matches(&self) -> Result<Option<bool>, Error> {
        let Some(present) = self.find(IPTC_DIGEST) else {
            return Ok(None);
        };
        let computed = digest(self.iim().unwrap_or_default())?;
        Ok(Some(present.data == computed))
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{any, prop_assert_eq, proptest};
    use proptest::strategy::Strategy;

    use super::{
        Block, IPTC, IPTC_DIGEST, PHOTOSHOP, SIGNATURES, Section, digest, is_raw_thumbnail,
        jpeg_thumbnail, read, shows_the_content, thumbnail, thumbnail_header,
    };
    use crate::iptc::Error;

    fn block(signature: [u8; 4], id: u16, name: &[u8], data: &[u8]) -> Block {
        Block {
            signature,
            id,
            name: name.to_vec(),
            data: data.to_vec(),
        }
    }

    /// MD5 of "abc", RFC 1321 appendix A.5.
    const ABC: [u8; 16] = [
        0x90, 0x01, 0x50, 0x98, 0x3c, 0xd2, 0x4f, 0xb0, 0xd6, 0x96, 0x3f, 0x7d, 0x28, 0xe1, 0x7f,
        0x72,
    ];

    /// MD5 of "", RFC 1321 appendix A.5.
    const EMPTY: [u8; 16] = [
        0xd4, 0x1d, 0x8c, 0xd9, 0x8f, 0x00, 0xb2, 0x04, 0xe9, 0x80, 0x09, 0x98, 0xec, 0xf8, 0x42,
        0x7e,
    ];

    /// Verifies: REQ-METADATA-13. Technique: partition. Oracle: reference.
    #[test]
    fn the_digest_is_md5_by_rfc_1321s_known_answers() {
        assert_eq!(digest(b""), Ok(EMPTY));
        assert_eq!(digest(b"abc"), Ok(ABC));
    }

    /// Verifies: REQ-METADATA-13. Technique: partition. Oracle: specification.
    #[test]
    fn a_section_spelled_from_the_specification_is_read_and_written_byte_for_byte() {
        let bytes = [
            // 8BIM 0x0404, no name (count 0, pad), 7 bytes of IIM and a pad.
            b'8', b'B', b'I', b'M', 0x04, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x07, //
            0x1C, 0x02, 0x00, 0x00, 0x02, 0x00, 0x04, 0x00, //
            // PHUT 0x0BB8 named "ab" (count 2, two letters, pad), 2 bytes.
            b'P', b'H', b'U', b'T', 0x0B, 0xB8, 0x02, b'a', b'b', 0x00, //
            0x00, 0x00, 0x00, 0x02, 0x01, 0x02, //
            // 8BIM 0x03ED named "a" (count 1, one letter: even), 1 byte and a pad.
            b'8', b'B', b'I', b'M', 0x03, 0xED, 0x01, b'a', //
            0x00, 0x00, 0x00, 0x01, 0x05, 0x00, //
            // AgHg 0x0001, no name, no data.
            b'A', b'g', b'H', b'g', 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        let section = Section {
            blocks: vec![
                block(
                    *b"8BIM",
                    IPTC,
                    b"",
                    &[0x1C, 0x02, 0x00, 0x00, 0x02, 0x00, 0x04],
                ),
                block(*b"PHUT", 0x0BB8, b"ab", &[1, 2]),
                block(*b"8BIM", 0x03ED, b"a", &[5]),
                block(*b"AgHg", 1, b"", b""),
            ],
            padding: 0,
        };
        assert_eq!(read(&bytes), Ok(section.clone()));
        assert_eq!(section.written(), Ok(bytes.to_vec()));
    }

    /// Verifies: REQ-METADATA-13. Technique: partition. Oracle: specification.
    #[test]
    fn padding_after_the_last_block_is_kept_and_a_missing_last_pad_forgiven() {
        let one = [
            b'D', b'C', b'S', b'R', 0x00, 0x07, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x09,
        ];
        let section = Section {
            blocks: vec![block(*b"DCSR", 7, b"", &[9])],
            padding: 0,
        };
        assert_eq!(read(&one), Ok(section.clone()));
        assert_eq!(section.written(), Ok([&one[..], &[0]].concat()));
        let padded = [&one[..], &[0, 0, 0]].concat();
        let section = Section {
            padding: 2,
            ..section
        };
        assert_eq!(read(&padded), Ok(section.clone()));
        assert_eq!(section.written(), Ok(padded));
        assert_eq!(read(&[]), Ok(Section::default()));
    }

    /// Verifies: REQ-METADATA-20. Technique: boundary. Oracle: specification.
    #[test]
    fn a_block_running_past_the_end_is_refused_at_its_start() {
        let mut bytes = vec![
            b'M', b'e', b'S', b'a', 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04,
        ];
        bytes.extend_from_slice(&[1, 2, 3, 4]);
        assert_eq!(read(&bytes).map(|section| section.blocks.len()), Ok(1));
        let second = bytes.len();
        bytes.extend_from_slice(&[b'8', b'B', b'I', b'M', 0x00, 0x03, 0x00, 0x00]);
        bytes.extend_from_slice(&[0x00, 0x00, 0x00, 0x03, 1, 2]);
        assert_eq!(read(&bytes), Err(Error::Resource { at: second }));
        assert_eq!(read(b"8BIM\x00\x03"), Err(Error::Resource { at: 0 }));
        assert_eq!(read(b"8BIM\x00\x03\x05ab"), Err(Error::Resource { at: 0 }));
        assert_eq!(
            read(b"8BIM\x00\x03\x00\x00\x00\x00"),
            Err(Error::Resource { at: 0 })
        );
        assert_eq!(
            read(b"8BIN\x00\x03\x00\x00"),
            Err(Error::Signature { at: 0 })
        );
    }

    /// Verifies: REQ-METADATA-13. Technique: boundary. Oracle: specification.
    #[test]
    fn a_name_past_255_bytes_is_refused_in_writing() {
        let mut section = Section {
            blocks: vec![block(*b"8BIM", 0x03ED, &[b'n'; 255], b"")],
            padding: 0,
        };
        let written = section.written().expect("255 bytes fit");
        assert_eq!(read(&written), Ok(section.clone()));
        section.blocks = vec![block(*b"8BIM", 0x03ED, &[b'n'; 256], b"")];
        assert_eq!(
            section.written(),
            Err(Error::Name {
                id: 0x03ED,
                length: 256,
            })
        );
    }

    /// Verifies: REQ-METADATA-13. Technique: scenario. Oracle: specification.
    #[test]
    fn setting_the_iim_writes_its_digest_beside_it_in_id_order() {
        let mut section = Section {
            blocks: vec![
                block(*b"8BIM", 0x03ED, b"", &[1]),
                block(*b"PHUT", IPTC, b"", &[2]),
                block(*b"8BIM", 0x0BB8, b"", &[3]),
            ],
            padding: 0,
        };
        assert_eq!(section.iim(), None);
        assert_eq!(section.digest_matches(), Ok(None));
        section.set_iim(b"abc").expect("MD5");
        assert_eq!(
            section.blocks,
            vec![
                block(*b"8BIM", 0x03ED, b"", &[1]),
                block(*b"PHUT", IPTC, b"", &[2]),
                block(*b"8BIM", IPTC, b"", b"abc"),
                block(*b"8BIM", IPTC_DIGEST, b"", &ABC),
                block(*b"8BIM", 0x0BB8, b"", &[3]),
            ]
        );
        assert_eq!(section.digest_matches(), Ok(Some(true)));
        // Written and read again, 0x0425 is the MD5 of 0x0404.
        let again = read(&section.written().expect("short blocks")).expect("a section");
        assert_eq!(again.iim(), Some(&b"abc"[..]));
        assert_eq!(digest(again.iim().unwrap_or_default()), Ok(ABC));
        assert_eq!(again.digest_matches(), Ok(Some(true)));
        // A second setting writes both in place.
        section.set_iim(b"").expect("MD5");
        assert_eq!(
            section.blocks.get(2),
            Some(&block(*b"8BIM", IPTC, b"", b""))
        );
        assert_eq!(
            section.blocks.get(3),
            Some(&block(*b"8BIM", IPTC_DIGEST, b"", &EMPTY))
        );
        assert_eq!(section.blocks.len(), 5);
    }

    /// Verifies: REQ-METADATA-13. Technique: decision-table. Oracle: specification.
    #[test]
    fn the_digest_matches_only_the_iim_it_was_made_of() {
        let stale = Section {
            blocks: vec![
                block(*b"8BIM", IPTC, b"", b"abd"),
                block(*b"8BIM", IPTC_DIGEST, b"", &ABC),
            ],
            padding: 0,
        };
        assert_eq!(stale.digest_matches(), Ok(Some(false)));
        let without = Section {
            blocks: vec![block(*b"8BIM", IPTC_DIGEST, b"", &EMPTY)],
            padding: 0,
        };
        assert_eq!(without.digest_matches(), Ok(Some(true)));
        let mut empty = Section::default();
        empty.set_iim(b"abc").expect("MD5");
        assert_eq!(
            empty.blocks,
            vec![
                block(*b"8BIM", IPTC, b"", b"abc"),
                block(*b"8BIM", IPTC_DIGEST, b"", &ABC)
            ]
        );
    }

    /// Verifies: REQ-METADATA-17. Technique: partition. Oracle: specification.
    /// The Photoshop File Formats Specification's "Thumbnail resource
    /// format": a JPEG thumbnail's image, and its header written anew from
    /// its size alone; raw pixels only under the header their size makes.
    #[test]
    fn a_thumbnail_resource_gives_its_jpeg_and_is_written_from_its_size_alone() {
        // Format 1, 1 by 2 pixels, 4 bytes a row, 8 whole, 3 compressed, 24
        // bits per pixel, one plane.
        let header: [u8; 28] = [
            0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 4, 0, 0, 0, 8, 0, 0, 0, 3, 0, 24, 0, 1,
        ];
        let data = [&header[..], b"jpg"].concat();
        assert_eq!(thumbnail(&data), Some(&b"jpg"[..]));
        assert_eq!(jpeg_thumbnail(b"jpg", 1, 2), Some(data.clone()));
        assert_eq!(thumbnail(&header[..3]), None);
        assert_eq!(thumbnail(&header[..4]), None);
        // Raw pixels, 8 bytes of them, under the header 1 by 2 makes.
        let mut raw = header.to_vec();
        raw[3] = 0;
        raw[23] = 8;
        raw.extend_from_slice(b"pixels!!");
        assert_eq!(thumbnail(&raw), None);
        assert!(is_raw_thumbnail(&raw));
        // A byte more or less, a field of its own, another format, a header
        // cut short: no raw pixels alone.
        assert!(!is_raw_thumbnail(&raw[..raw.len() - 1]));
        assert!(!is_raw_thumbnail(&[&raw[..], b"!"].concat()));
        let mut own = raw.clone();
        own[26] = 0x4b;
        assert!(!is_raw_thumbnail(&own));
        assert!(!is_raw_thumbnail(&data));
        assert!(!is_raw_thumbnail(&header[..10]));
        // A width whose rows would not fit four bytes, and a whole past
        // what 64 bits count.
        assert_eq!(thumbnail_header(0, u32::MAX, 2, 0), None);
        assert_eq!(thumbnail_header(0, u32::MAX, u32::MAX, 0), None);
        let mut widest = raw.clone();
        widest[4..12].copy_from_slice(&[0xff; 8]);
        assert!(!is_raw_thumbnail(&widest));
    }

    /// Verifies: REQ-METADATA-17. Technique: decision-table. Oracle: specification.
    /// The resources that show the content are Photoshop's own, at the
    /// length the specification gives each.
    #[test]
    fn a_resource_shows_the_content_only_as_photoshop_writes_it() {
        let mut profile = vec![0; 132];
        profile[3] = 132;
        for (signature, id, length, shows) in [
            (PHOTOSHOP, 0x03ed, 16, true),
            (PHOTOSHOP, 0x03ed, 17, false),
            (*b"MeSa", 0x03ed, 16, false),
            (PHOTOSHOP, 0x0416, 2, true),
            (PHOTOSHOP, 0x0417, 2, true),
            (PHOTOSHOP, 0x0417, 4, false),
            (PHOTOSHOP, 0x0428, 12, true),
            (PHOTOSHOP, 0x0428, 8, false),
            (PHOTOSHOP, 0x040b, 16, false),
        ] {
            let data = vec![0; length];
            assert_eq!(
                shows_the_content(&block(signature, id, b"", &data)),
                shows,
                "{id:#06x} of {length} bytes"
            );
        }
        assert!(shows_the_content(&block(PHOTOSHOP, 0x040f, b"", &profile)));
        assert!(!shows_the_content(&block(
            PHOTOSHOP,
            0x040f,
            b"",
            &profile[..131]
        )));
        assert!(!shows_the_content(&block(
            PHOTOSHOP,
            0x040f,
            b"",
            &profile[..2]
        )));
        let short = [&[0, 0, 0, 4][..]].concat();
        assert!(!shows_the_content(&block(PHOTOSHOP, 0x040f, b"", &short)));
    }

    fn sections() -> impl Strategy<Value = Section> {
        let one = (
            proptest::sample::select(SIGNATURES.to_vec()),
            any::<u16>(),
            proptest::collection::vec(any::<u8>(), 0..6),
            proptest::collection::vec(any::<u8>(), 0..40),
        )
            .prop_map(|(signature, id, name, data)| Block {
                signature,
                id,
                name,
                data,
            });
        (proptest::collection::vec(one, 0..8), 0_usize..4)
            .prop_map(|(blocks, padding)| Section { blocks, padding })
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-METADATA-13. Technique: property. Oracle: relation.
        #[test]
        fn every_section_written_reads_back_as_itself(section in sections()) {
            let written = section.written().expect("short names");
            prop_assert_eq!(read(&written), Ok(section));
        }

        /// Verifies: REQ-METADATA-13. Technique: property. Oracle: invariant.
        #[test]
        fn setting_the_iim_keeps_every_other_block_in_place(
            section in sections(),
            iim in proptest::collection::vec(any::<u8>(), 0..64),
        ) {
            let mut set = section.clone();
            set.set_iim(&iim).expect("MD5");
            prop_assert_eq!(set.iim(), Some(&iim[..]));
            prop_assert_eq!(set.digest_matches(), Ok(Some(true)));
            let ours = |block: &&Block| block.signature == PHOTOSHOP && matches!(block.id, IPTC | IPTC_DIGEST);
            let others = |section: &Section| -> Vec<Block> {
                section.blocks.iter().filter(|block| !ours(block)).cloned().collect()
            };
            prop_assert_eq!(others(&set), others(&section));
        }

        /// Verifies: REQ-METADATA-20. Technique: property. Oracle: invariant.
        #[test]
        fn any_bytes_read_to_a_section_or_a_refusal(
            bytes in proptest::collection::vec(any::<u8>(), 0..256),
            signature in proptest::sample::select(SIGNATURES.to_vec()),
        ) {
            for input in [bytes.clone(), [&signature[..], &bytes].concat()] {
                if let Ok(section) = read(&input) {
                    let written = section.written().expect("names read are short");
                    prop_assert_eq!(read(&written), Ok(section));
                }
            }
        }
    }
}
