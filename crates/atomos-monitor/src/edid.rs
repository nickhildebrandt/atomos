// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! A monitor's EDID read: who made it, which product and which one of them
//! it is, its name, its size, and the timing it prefers -- what the base
//! block of VESA's E-EDID 1.3 and 1.4 says, as the kernel hands it over in
//! a connector's `EDID` blob.
//!
//! The block is the display's own words, and a hostile or broken one is no
//! rarer than a broken cable: it is read under one rule, the block's own
//! checksum, and refused whole where that fails or its header is not
//! EDID's. Its text is kept to printable ASCII, so that a name goes to the
//! clients and the journal as nothing but letters. Extension blocks (CTA-861,
//! `DisplayID`) are counted, not read: what the base block says is all the
//! monitor configuration of this slice needs (roadmap M22.9).

/// The fixed header every EDID starts with.
const HEADER: [u8; 8] = [0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00];

/// The size of a block.
const BLOCK: usize = 128;

/// Where the four 18-byte descriptors of the base block start.
const DESCRIPTORS: usize = 54;

/// A display descriptor's tag: the monitor's name.
const TAG_NAME: u8 = 0xfc;

/// A display descriptor's tag: its serial number, as text.
const TAG_SERIAL: u8 = 0xff;

/// What an EDID says of its monitor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Edid {
    /// The maker's three-letter PNP ID (`DEL`, `SAM`, `BOE`).
    pub manufacturer: String,
    /// The maker's product code.
    pub product: u16,
    /// The serial number, where the monitor gives one other than nought.
    pub serial: Option<u32>,
    /// The serial number as text, where a descriptor gives it.
    pub serial_text: Option<String>,
    /// The monitor's name, where a descriptor gives it.
    pub name: Option<String>,
    /// The size of the picture in millimetres, across and down: the
    /// preferred timing's, where it says one, the block's whole centimetres
    /// otherwise; none where neither does.
    pub size_millimetres: Option<(u32, u32)>,
    /// The timing the monitor prefers: the first detailed timing, the
    /// panel's native one.
    pub preferred: Option<Timing>,
}

/// A detailed timing descriptor's timing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Timing {
    /// The pixels shown across.
    pub width: u16,
    /// The lines shown down.
    pub height: u16,
    /// The pixel clock, in kilohertz.
    pub clock_khz: u32,
    /// The pixels of a line, blanking included.
    pub htotal: u16,
    /// The lines of a frame, blanking included.
    pub vtotal: u16,
    /// Whether a frame is two interlaced fields.
    pub interlaced: bool,
}

impl Timing {
    /// Its refresh rate, in millihertz: the pixel clock over the pixels of
    /// a frame, blanking included; nought for a frame of none.
    #[must_use]
    pub fn refresh_millihertz(&self) -> u32 {
        let pixels = u64::from(self.htotal) * u64::from(self.vtotal);
        u64::from(self.clock_khz)
            .saturating_mul(1_000_000)
            .checked_div(pixels)
            .map_or(0, |millihertz| {
                u32::try_from(millihertz).unwrap_or(u32::MAX)
            })
    }
}

/// Why an EDID was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// Shorter than its base block.
    #[error("an EDID of {0} bytes, shorter than its base block of 128")]
    Short(usize),
    /// It does not start with EDID's header.
    #[error("no EDID: its header is not 00 ff ff ff ff ff ff 00")]
    Header,
    /// The base block's bytes do not add up to nought.
    #[error("the EDID's base block fails its checksum")]
    Checksum,
}

/// The EDID `bytes` hold: their base block read; the extension blocks
/// after it -- CTA-861, `DisplayID` -- are not (roadmap M22.9).
///
/// # Errors
///
/// [`Error`]: fewer than 128 bytes, no EDID header, or a base block whose
/// checksum fails.
pub fn read(bytes: &[u8]) -> Result<Edid, Error> {
    let block: &[u8; BLOCK] = bytes.first_chunk().ok_or(Error::Short(bytes.len()))?;
    if block[..8] != HEADER {
        return Err(Error::Header);
    }
    if block.iter().fold(0_u8, |sum, &byte| sum.wrapping_add(byte)) != 0 {
        return Err(Error::Checksum);
    }
    let maker = u16::from_be_bytes([block[8], block[9]]);
    let manufacturer = [10_u16, 5, 0]
        .iter()
        .map(|&shift| letter((maker >> shift) & 0x1f))
        .collect();
    let serial = u32::from_le_bytes([block[12], block[13], block[14], block[15]]);
    let (mut name, mut serial_text, mut preferred, mut picture) = (None, None, None, None);
    for descriptor in block[DESCRIPTORS..DESCRIPTORS + 4 * 18].as_chunks::<18>().0 {
        if descriptor[0] != 0 || descriptor[1] != 0 {
            // A detailed timing: the first is the preferred one.
            if preferred.is_none() {
                preferred = Some(timing(descriptor));
                let across = u32::from(descriptor[12]) | (u32::from(descriptor[14] >> 4) << 8);
                let down = u32::from(descriptor[13]) | (u32::from(descriptor[14] & 0x0f) << 8);
                picture = (across > 0 && down > 0).then_some((across, down));
            }
            continue;
        }
        match descriptor[3] {
            TAG_NAME => name = text(&descriptor[5..]),
            TAG_SERIAL => serial_text = text(&descriptor[5..]),
            _ => {}
        }
    }
    let centimetres = (block[21] > 0 && block[22] > 0)
        .then(|| (u32::from(block[21]) * 10, u32::from(block[22]) * 10));
    Ok(Edid {
        manufacturer,
        product: u16::from_le_bytes([block[10], block[11]]),
        serial: (serial != 0).then_some(serial),
        serial_text,
        name,
        size_millimetres: picture.or(centimetres),
        preferred,
    })
}

/// The letter a PNP ID's five bits are, `A` for 1; `?` for one that is
/// none.
fn letter(bits: u16) -> char {
    match u8::try_from(bits) {
        Ok(bits @ 1..=26) => char::from(b'A' + bits - 1),
        _ => '?',
    }
}

/// A detailed timing descriptor's timing.
fn timing(descriptor: &[u8]) -> Timing {
    let high = |byte: u8| u16::from(byte >> 4) << 8;
    let low = |byte: u8| u16::from(byte & 0x0f) << 8;
    let width = u16::from(descriptor[2]) | high(descriptor[4]);
    let hblank = u16::from(descriptor[3]) | low(descriptor[4]);
    let height = u16::from(descriptor[5]) | high(descriptor[7]);
    let vblank = u16::from(descriptor[6]) | low(descriptor[7]);
    Timing {
        width,
        height,
        clock_khz: u32::from(u16::from_le_bytes([descriptor[0], descriptor[1]])) * 10,
        htotal: width + hblank,
        vtotal: height + vblank,
        interlaced: descriptor[17] & 0x80 != 0,
    }
}

/// A descriptor's text: up to its line feed, printable ASCII alone, its
/// padding taken off; none where nothing is left.
fn text(bytes: &[u8]) -> Option<String> {
    let kept: String = bytes
        .iter()
        .take_while(|&&byte| byte != b'\n')
        .filter(|byte| byte.is_ascii_graphic() || **byte == b' ')
        .map(|&byte| char::from(byte))
        .collect();
    let kept = kept.trim();
    (!kept.is_empty()).then(|| kept.to_owned())
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{any, prop, proptest};

    use super::{Edid, Error, HEADER, Timing, read, text};

    /// A base block of EDID 1.4 as a 14-inch laptop panel's says it --
    /// BOE's product 0x0a3e, 1920x1080 at 60 Hz, 309 by 174 millimetres --
    /// with its checksum made, and its name descriptor saying `name`.
    fn panel(name: &[u8]) -> Vec<u8> {
        let mut block = vec![0_u8; 128];
        block[..8].copy_from_slice(&HEADER);
        // "BOE": B=2, O=15, E=5.
        let maker: u16 = (2 << 10) | (15 << 5) | 5;
        block[8..10].copy_from_slice(&maker.to_be_bytes());
        block[10..12].copy_from_slice(&0x0a3e_u16.to_le_bytes());
        block[18] = 1;
        block[19] = 4;
        block[21] = 31;
        block[22] = 17;
        // The preferred timing: 138.5 MHz, 1920 + 160 by 1080 + 31, 309 by
        // 174 millimetres.
        let timing = [
            0x1a, 0x36, 0x80, 0xa0, 0x70, 0x38, 0x1f, 0x40, 0x30, 0x20, 0x35, 0x00, 0x35, 0xae,
            0x10, 0x00, 0x00, 0x1a,
        ];
        block[54..72].copy_from_slice(&timing);
        block[72..77].copy_from_slice(&[0, 0, 0, 0xfc, 0]);
        let mut text = name.to_vec();
        text.resize(13, b' ');
        block[77..90].copy_from_slice(&text);
        block[90..95].copy_from_slice(&[0, 0, 0, 0xff, 0]);
        block[95..108].copy_from_slice(b"0123456789\n  ");
        // A dummy descriptor (tag 0x10).
        block[108..113].copy_from_slice(&[0, 0, 0, 0x10, 0]);
        sealed(block)
    }

    /// `block` with its checksum made.
    fn sealed(mut block: Vec<u8>) -> Vec<u8> {
        let sum = block[..127]
            .iter()
            .fold(0_u8, |sum, &byte| sum.wrapping_add(byte));
        block[127] = 0_u8.wrapping_sub(sum);
        block
    }

    /// Verifies: R22.41. Technique: partition. Oracle: specification.
    #[test]
    fn a_panel_s_maker_product_name_size_and_native_timing_are_read() {
        let edid = read(&panel(b"LAPTOP PANEL\n")).expect("an EDID");
        assert_eq!(
            edid,
            Edid {
                manufacturer: String::from("BOE"),
                product: 0x0a3e,
                serial: None,
                serial_text: Some(String::from("0123456789")),
                name: Some(String::from("LAPTOP PANEL")),
                size_millimetres: Some((309, 174)),
                preferred: Some(Timing {
                    width: 1920,
                    height: 1080,
                    clock_khz: 138_500,
                    htotal: 2080,
                    vtotal: 1111,
                    interlaced: false,
                }),
            }
        );
    }

    /// Verifies: R22.41. Technique: partition. Oracle: specification.
    #[test]
    fn the_block_s_centimetres_stand_where_no_timing_gives_the_size() {
        let mut block = panel(b"X");
        // The timing's image size nought: the block's 31 by 17 centimetres.
        block[66] = 0;
        block[67] = 0;
        block[68] = 0;
        block[12..16].copy_from_slice(&7_u32.to_le_bytes());
        block[126] = 1;
        let edid = read(&sealed(block)).expect("an EDID");
        assert_eq!(edid.size_millimetres, Some((310, 170)));
        assert_eq!(edid.serial, Some(7));
        // Neither: no size; no timing at all: none preferred.
        let mut block = panel(b"X");
        block[21] = 0;
        block[54..72].fill(0);
        block[54 + 3] = 0x10;
        let edid = read(&sealed(block)).expect("an EDID");
        assert_eq!((edid.size_millimetres, edid.preferred), (None, None));
    }

    /// Verifies: R22.41. Technique: partition. Oracle: specification.
    #[test]
    fn an_interlaced_timing_says_so_and_a_second_timing_is_not_the_preferred_one() {
        let mut block = panel(b"X");
        block[71] |= 0x80;
        // A second detailed timing in place of the name.
        let second: Vec<u8> = block[54..72].to_vec();
        block[72..90].copy_from_slice(&second);
        block[72 + 2] = 0;
        let edid = read(&sealed(block)).expect("an EDID");
        let preferred = edid.preferred.expect("a timing");
        assert!(preferred.interlaced);
        assert_eq!(preferred.width, 1920);
        assert_eq!(edid.name, None);
    }

    /// Verifies: R22.41. Technique: partition. Oracle: specification.
    #[test]
    fn a_maker_s_letters_out_of_the_alphabet_are_question_marks() {
        let mut block = panel(b"X");
        // 0 and 27, then A.
        let maker: u16 = (27 << 5) | 1;
        block[8..10].copy_from_slice(&maker.to_be_bytes());
        let edid = read(&sealed(block)).expect("an EDID");
        assert_eq!(edid.manufacturer, "??A");
    }

    /// Verifies: R22.41. Technique: partition. Oracle: specification.
    #[test]
    fn a_name_is_kept_to_printable_ascii_and_an_empty_one_is_none() {
        assert_eq!(
            text(b"Dell\x1b[31m U2720Q\n"),
            Some(String::from("Dell[31m U2720Q"))
        );
        assert_eq!(text(b"caf\xc3\xa9\n"), Some(String::from("caf")));
        assert_eq!(text(b"\n           "), None);
        assert_eq!(text(b"      "), None);
        let edid = read(&panel(b"\x07\x08")).expect("an EDID");
        assert_eq!(edid.name, None);
    }

    /// Verifies: R22.41. Technique: partition. Oracle: specification.
    #[test]
    fn what_is_no_edid_is_refused_whole() {
        assert_eq!(read(&[0; 127]), Err(Error::Short(127)));
        let mut block = panel(b"X");
        block[0] = 1;
        assert_eq!(read(&sealed(block)), Err(Error::Header));
        let mut block = panel(b"X");
        block[100] ^= 1;
        assert_eq!(read(&block), Err(Error::Checksum));
        assert_eq!(
            Error::Short(3).to_string(),
            "an EDID of 3 bytes, shorter than its base block of 128"
        );
        // An extension block after the base block is no part of its sum.
        let mut two = panel(b"X");
        two.extend([0xaa; 128]);
        assert!(read(&two).is_ok());
    }

    /// Asserts that `edid`'s texts are printable, trimmed and within a
    /// descriptor's 13 bytes, and its maker three letters.
    fn printable(edid: &Edid) {
        for text in [&edid.name, &edid.serial_text].into_iter().flatten() {
            assert!(
                text.bytes()
                    .all(|byte| byte.is_ascii_graphic() || byte == b' ')
            );
            assert!(!text.is_empty() && text.len() <= 13 && text.trim() == text);
        }
        assert_eq!(edid.manufacturer.len(), 3);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: R22.41. Technique: property. Oracle: invariant.
        #[test]
        fn bytes_are_an_edid_or_refused_and_its_texts_printable(
            bytes in prop::collection::vec(any::<u8>(), 0..300)
        ) {
            if let Ok(edid) = read(&bytes) {
                printable(&edid);
            }
        }

        /// Verifies: R22.41. Technique: property. Oracle: invariant.
        #[test]
        fn any_name_and_serial_a_descriptor_holds_are_read_printable(
            name in prop::collection::vec(any::<u8>(), 13),
            serial in prop::collection::vec(any::<u8>(), 13),
        ) {
            let mut block = panel(b"X");
            block[77..90].copy_from_slice(&name);
            block[95..108].copy_from_slice(&serial);
            let edid = read(&sealed(block)).expect("an EDID");
            printable(&edid);
            let kept = |bytes: &[u8]| bytes
                .iter()
                .take_while(|&&byte| byte != b'\n')
                .any(u8::is_ascii_graphic);
            assert_eq!(edid.name.is_some(), kept(&name));
            assert_eq!(edid.serial_text.is_some(), kept(&serial));
        }

        /// Verifies: R22.41. Technique: property. Oracle: invariant.
        #[test]
        fn any_base_block_with_its_header_and_checksum_is_read(
            body in prop::collection::vec(any::<u8>(), 120)
        ) {
            let mut block = HEADER.to_vec();
            block.extend(body);
            let edid = read(&sealed(block));
            assert!(edid.is_ok(), "{edid:?}");
        }
    }
}
