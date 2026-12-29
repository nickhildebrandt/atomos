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

    use super::{Block, IPTC, IPTC_DIGEST, PHOTOSHOP, SIGNATURES, Section, digest, read};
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
