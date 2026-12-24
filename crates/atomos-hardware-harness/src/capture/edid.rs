// SPDX-License-Identifier: Apache-2.0

//! A display's EDID (VESA E-EDID 1.4), read to what identifies the panel
//! -- its serial number and its serial-number descriptor -- and that taken
//! out for a capture: the number made nought, the descriptor's text `0`,
//! and the block's checksum made again, so that every reader still takes
//! it (decision 0263's capture; the decemberplan's #4).
//!
//! The base block is 128 bytes: the fixed header, the manufacturer and
//! product, the serial number as 32 bits little-endian at byte 12, and four
//! 18-byte descriptors from byte 54, of which tag `0xff` is the display's
//! serial number as up to 13 bytes of text, ended by a line feed and
//! padded with spaces. Byte 126 counts the extension blocks after it, and
//! byte 127 makes the block's bytes sum to nought. Extension blocks are
//! kept as they are; their own checksums do not change. An EDID with a
//! `DisplayID` extension (tag `0x70`) is not scrubbed at all: its Product
//! Identification data block holds a serial of its own, which is not read
//! here, so it is refused rather than kept with that serial in it.

/// The bytes every EDID begins with.
pub const HEADER: [u8; 8] = [0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00];

/// The length of a block.
pub const BLOCK: usize = 128;

/// Where the serial number is.
const SERIAL: std::ops::Range<usize> = 12..16;

/// Where the four descriptors begin.
const DESCRIPTORS: [usize; 4] = [54, 72, 90, 108];

/// The tag of the display's serial-number descriptor.
const SERIAL_TAG: u8 = 0xff;

/// The tag of a `DisplayID` extension block (VESA E-EDID 1.4, A.2).
pub const DISPLAY_ID: u8 = 0x70;

/// Why bytes are not an EDID.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// Shorter than its base block.
    #[error("an EDID of {0} bytes is shorter than its base block of 128")]
    Short(usize),
    /// Not the fixed header.
    #[error("the EDID does not begin with its fixed header")]
    Header,
    /// Not the length its base block says.
    #[error("the EDID is {length} bytes and its base block counts {extensions} extensions")]
    Length {
        /// Its length.
        length: usize,
        /// The extension blocks its base block counts.
        extensions: u8,
    },
    /// A `DisplayID` extension block, whose serial is not taken out.
    #[error(
        "the EDID's extension block {0} is DisplayID's, whose own serial is not taken out: it is not kept"
    )]
    DisplayId(usize),
}

/// An EDID, read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Edid {
    bytes: Vec<u8>,
}

/// `bytes` read as an EDID: the base block and the extension blocks it
/// counts, the base block's checksum not held to, as a panel's own EDID is
/// read by the kernel too.
///
/// # Errors
///
/// [`Error`] where it is shorter than its base block, does not begin with
/// the header, or is not as long as its blocks.
pub fn read(bytes: &[u8]) -> Result<Edid, Error> {
    if bytes.len() < BLOCK {
        return Err(Error::Short(bytes.len()));
    }
    if bytes[..HEADER.len()] != HEADER {
        return Err(Error::Header);
    }
    let extensions = bytes[126];
    if bytes.len() != BLOCK * (1 + usize::from(extensions)) {
        return Err(Error::Length {
            length: bytes.len(),
            extensions,
        });
    }
    Ok(Edid {
        bytes: bytes.to_vec(),
    })
}

impl Edid {
    /// Its serial number, nought where the panel has none.
    #[must_use]
    pub fn serial(&self) -> u32 {
        u32::from_le_bytes([
            self.bytes[SERIAL.start],
            self.bytes[SERIAL.start + 1],
            self.bytes[SERIAL.start + 2],
            self.bytes[SERIAL.start + 3],
        ])
    }

    /// The text of each serial-number descriptor, up to its line feed,
    /// trailing spaces taken off.
    #[must_use]
    pub fn serial_texts(&self) -> Vec<String> {
        DESCRIPTORS
            .iter()
            .filter(|&&at| self.is_serial_descriptor(at))
            .map(|&at| {
                let text = &self.bytes[at + 5..at + 18];
                let ended = text.split(|byte| *byte == b'\n').next().unwrap_or(text);
                String::from_utf8_lossy(ended).trim_end().to_owned()
            })
            .collect()
    }

    /// Whether the descriptor at `at` is a serial number's: a display
    /// descriptor (its first two bytes nought) of tag `0xff`.
    fn is_serial_descriptor(&self, at: usize) -> bool {
        self.bytes[at..at + 3] == [0, 0, 0] && self.bytes[at + 3] == SERIAL_TAG
    }

    /// The EDID with its serial number nought and each serial-number
    /// descriptor's text `0`, the base block's checksum made again.
    ///
    /// # Errors
    ///
    /// [`Error::DisplayId`] where an extension block is `DisplayID`'s.
    pub fn scrubbed(&self) -> Result<Vec<u8>, Error> {
        if let Some(block) = self
            .bytes
            .chunks(BLOCK)
            .skip(1)
            .position(|block| block[0] == DISPLAY_ID)
        {
            return Err(Error::DisplayId(block + 1));
        }
        let mut bytes = self.bytes.clone();
        bytes[SERIAL].fill(0);
        for at in DESCRIPTORS {
            if self.is_serial_descriptor(at) {
                let text = &mut bytes[at + 5..at + 18];
                text.fill(b' ');
                text[..2].copy_from_slice(b"0\n");
            }
        }
        let sum = bytes[..BLOCK - 1]
            .iter()
            .fold(0_u8, |sum, byte| sum.wrapping_add(*byte));
        bytes[BLOCK - 1] = 0_u8.wrapping_sub(sum);
        Ok(bytes)
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{BLOCK, Error, HEADER, read};

    /// A base block of a panel with `serial` and, in its second descriptor,
    /// the serial-number text `text`; its checksum right.
    fn panel(serial: u32, text: &[u8], extensions: u8) -> Vec<u8> {
        let mut bytes = vec![0_u8; BLOCK * (1 + usize::from(extensions))];
        bytes[..8].copy_from_slice(&HEADER);
        // AUO, product 0x8ba3.
        bytes[8..12].copy_from_slice(&[0x06, 0xaf, 0xa3, 0x8b]);
        bytes[12..16].copy_from_slice(&serial.to_le_bytes());
        bytes[72..77].copy_from_slice(&[0, 0, 0, 0xff, 0]);
        bytes[77..90].fill(b' ');
        bytes[77..77 + text.len()].copy_from_slice(text);
        bytes[77 + text.len()] = b'\n';
        // A monitor name in the third, which stays.
        bytes[90..95].copy_from_slice(&[0, 0, 0, 0xfc, 0]);
        bytes[95..103].copy_from_slice(b"Panel  \n");
        bytes[126] = extensions;
        let sum = bytes[..127]
            .iter()
            .fold(0_u8, |sum, byte| sum.wrapping_add(*byte));
        bytes[127] = 0_u8.wrapping_sub(sum);
        bytes
    }

    fn summed(block: &[u8]) -> u8 {
        block.iter().fold(0_u8, |sum, byte| sum.wrapping_add(*byte))
    }

    #[test]
    fn a_panel_s_serial_and_its_descriptor_are_read_and_scrubbed_with_its_checksum_made_again() {
        let bytes = panel(0x1234_5678, b"5CD3401ABC", 1);
        let edid = read(&bytes).expect("an EDID");
        assert_eq!(edid.serial(), 0x1234_5678);
        assert_eq!(edid.serial_texts(), ["5CD3401ABC"]);
        let scrubbed = edid.scrubbed().expect("scrubbed");
        assert_eq!(scrubbed.len(), bytes.len());
        assert_eq!(summed(&scrubbed[..BLOCK]), 0);
        let again = read(&scrubbed).expect("still an EDID");
        assert_eq!(again.serial(), 0);
        assert_eq!(again.serial_texts(), ["0"]);
        // Everything else is as it was: the name, the product, the
        // extension block.
        assert_eq!(scrubbed[90..103], bytes[90..103]);
        assert_eq!(scrubbed[8..12], bytes[8..12]);
        assert_eq!(scrubbed[BLOCK..], bytes[BLOCK..]);
        assert!(!scrubbed.windows(10).any(|window| window == b"5CD3401ABC"));
    }

    #[test]
    fn an_edid_with_a_display_id_extension_is_not_scrubbed_but_refused() {
        // A monitor's DisplayID 1.3 extension: its Product Identification
        // block (tag 0x00) holds the serial 0x0bad_cafe at its bytes 5 to 8.
        let mut bytes = panel(0x1234_5678, b"5CD3401ABC", 2);
        bytes[2 * BLOCK..2 * BLOCK + 5].copy_from_slice(&[0x70, 0x13, 0x0c, 0x00, 0x00]);
        bytes[2 * BLOCK + 5..2 * BLOCK + 8].copy_from_slice(&[0x00, 0x00, 0x0c]);
        bytes[2 * BLOCK + 13..2 * BLOCK + 17].copy_from_slice(&0x0bad_cafe_u32.to_le_bytes());
        let edid = read(&bytes).expect("an EDID");
        assert_eq!(edid.scrubbed(), Err(Error::DisplayId(2)));
        assert_eq!(
            Error::DisplayId(2).to_string(),
            "the EDID's extension block 2 is DisplayID's, whose own serial is not taken out: it is not kept"
        );
    }

    #[test]
    fn what_is_not_an_edid_is_refused_and_said_why() {
        assert_eq!(read(&[0; 64]), Err(Error::Short(64)));
        assert_eq!(read(&[0; 128]), Err(Error::Header));
        let mut counted = panel(1, b"x", 0);
        counted[126] = 2;
        assert_eq!(
            read(&counted),
            Err(Error::Length {
                length: 128,
                extensions: 2
            })
        );
        assert_eq!(
            Error::Length {
                length: 128,
                extensions: 2
            }
            .to_string(),
            "the EDID is 128 bytes and its base block counts 2 extensions"
        );
        assert_eq!(
            Error::Short(3).to_string(),
            "an EDID of 3 bytes is shorter than its base block of 128"
        );
    }

    #[test]
    fn a_descriptor_that_fills_its_thirteen_bytes_is_read_whole() {
        let mut bytes = panel(0, b"ABCDEFGHIJKL", 0);
        bytes[77..90].copy_from_slice(b"ABCDEFGHIJKLM");
        assert_eq!(
            read(&bytes).expect("an EDID").serial_texts(),
            ["ABCDEFGHIJKLM"]
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Whatever reads as an EDID scrubs to one that reads again, as
        /// long, its base block summing to nought, with no serial left.
        #[test]
        fn a_scrubbed_edid_reads_again_without_its_serial(
            serial in any::<u32>(),
            body in proptest::collection::vec(any::<u8>(), BLOCK - 8),
        ) {
            let mut bytes = HEADER.to_vec();
            bytes.extend(body);
            bytes[12..16].copy_from_slice(&serial.to_le_bytes());
            bytes[126] = 0;
            let edid = read(&bytes).expect("an EDID");
            let written = edid.scrubbed().expect("a base block alone");
            let scrubbed = read(&written).expect("again");
            prop_assert_eq!(scrubbed.serial(), 0);
            prop_assert!(scrubbed.serial_texts().iter().all(|text| text == "0"));
            prop_assert_eq!(summed(&written[..BLOCK]), 0);
        }
    }
}
