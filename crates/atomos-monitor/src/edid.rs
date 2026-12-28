// SPDX-License-Identifier: GPL-3.0-or-later

//! A monitor's EDID read: who made it, which product and which one of them
//! it is, its name, its size, the timing it prefers and its colours --
//! what the base block of VESA's E-EDID 1.3 and 1.4 says, and the native
//! gamut a `DisplayID` 2 extension states, as the kernel hands them over in
//! a connector's `EDID` blob.
//!
//! The blocks are the display's own words, and a hostile or broken one is
//! no rarer than a broken cable: each is read under one rule, its own
//! checksum. The base block is refused whole where that fails or its
//! header is not EDID's; the extension blocks are read only for the
//! colours, which are refused whole ([`Unread`]) where a block the base
//! block names is missing or fails its checksum, or a `DisplayID`
//! section's own checksum or lengths do not hold -- the monitor is still
//! known by its base block, and no colour is taken from a block that may
//! be anything (decision 0430). Its text is kept to printable ASCII, so
//! that a name goes to the clients and the journal as nothing but letters.
//!
//! Of the extensions, `DisplayID` 2's Display Parameters block alone says
//! anything of the panel's colours: CTA-861's Colorimetry block names the
//! colorimetries the display accepts in a signal, which atomos never
//! sends (HDR output and its signalling are out, D-20261225-0414-6), and
//! `DisplayID` 1's Color Characteristics block names primaries and white
//! points of temporal or spatial colour without saying which the panel's
//! native ones are.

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

/// The feature byte's bit that says sRGB is the display's default colour
/// space (VESA E-EDID 1.4, its feature support byte).
const FEATURE_SRGB: u8 = 0x04;

/// An extension block's tag: `DisplayID`.
const DISPLAY_ID: u8 = 0x70;

/// A `DisplayID` 2 data block's tag: the display's parameters.
const DISPLAY_PARAMETERS: u8 = 0x21;

/// The Display Parameters block's feature bit that says its chromaticities
/// are CIE 1976 u'v', not 1931 xy.
const CIE_1976: u8 = 0x40;

/// How far a `DisplayID` gamut may lie from the base block's and still be
/// the same, in 4096ths: two of the base block's ten-bit steps, one for
/// each field's rounding.
const AGREEING: u16 = 8;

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
    /// The colours it states, where its extension blocks read.
    pub colour: Result<Colour, Unread>,
}

/// A gamut as an EDID states it: its primaries and its white, each CIE
/// 1931 x and y a whole number of `denominator`ths.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Gamut {
    /// The red primary's x and y.
    pub red: [u16; 2],
    /// The green primary's.
    pub green: [u16; 2],
    /// The blue primary's.
    pub blue: [u16; 2],
    /// The white point's.
    pub white: [u16; 2],
    /// 1024 for the base block's ten-bit fields, 4096 for `DisplayID`'s
    /// twelve.
    pub denominator: u16,
}

/// The colours a display states of itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Colour {
    /// The base block's gamut, which every EDID states.
    pub base: Gamut,
    /// Whether the base block declares sRGB the display's default colour
    /// space.
    pub srgb_default: bool,
    /// The native gamut a `DisplayID` 2 extension states, in CIE 1931,
    /// where one does.
    pub display_id: Option<Gamut>,
}

impl Colour {
    /// The gamut the display is shown by: `DisplayID`'s, the finer, where
    /// it states one, the base block's otherwise.
    ///
    /// # Errors
    ///
    /// [`Disagreeing`] where the two differ by more than their fields'
    /// rounding: a display stating two gamuts has stated none.
    pub fn gamut(&self) -> Result<Gamut, Disagreeing> {
        let Some(finer) = self.display_id else {
            return Ok(self.base);
        };
        let corners = |gamut: &Gamut| [gamut.red, gamut.green, gamut.blue, gamut.white];
        let agree = corners(&self.base)
            .iter()
            .flatten()
            .zip(corners(&finer).iter().flatten())
            .all(|(&base, &fine)| (base * 4).abs_diff(fine) <= AGREEING);
        if agree { Ok(finer) } else { Err(Disagreeing) }
    }
}

/// A display whose base block and `DisplayID` extension state different
/// gamuts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the EDID's base block and its DisplayID extension state different gamuts")]
pub struct Disagreeing;

/// Why an EDID's colours are not read, though its base block is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Unread {
    /// The base block names more extension blocks than follow it.
    #[error("the EDID names {named} extension blocks and holds {held}")]
    Missing {
        /// The blocks it names.
        named: u8,
        /// The whole blocks after the base block.
        held: usize,
    },
    /// An extension block's bytes do not add up to nought.
    #[error("the EDID's extension block {0} fails its checksum")]
    Checksum(usize),
    /// A `DisplayID` section's checksum fails, or its length or a data
    /// block's runs past it.
    #[error("the DisplayID section of the EDID's extension block {0} is broken")]
    DisplayId(usize),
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

/// The EDID `bytes` hold: their base block read, and the colours its
/// extension blocks state where they read.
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
    if !sums_to_nought(block) {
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
        colour: colour(block, &bytes[BLOCK..]),
    })
}

/// Whether `bytes` add up to nought, as a block's or a section's checksum
/// makes them.
fn sums_to_nought(bytes: &[u8]) -> bool {
    bytes.iter().fold(0_u8, |sum, &byte| sum.wrapping_add(byte)) == 0
}

/// The colours the base block `block` and the extension blocks `rest`
/// state: refused whole where a block it names is missing or broken.
fn colour(block: &[u8; BLOCK], rest: &[u8]) -> Result<Colour, Unread> {
    let named = block[126];
    let (blocks, _) = rest.as_chunks::<BLOCK>();
    let extensions = blocks.get(..usize::from(named)).ok_or(Unread::Missing {
        named,
        held: blocks.len(),
    })?;
    let mut display_id = None;
    for (index, extension) in extensions.iter().enumerate() {
        let number = index + 1;
        if !sums_to_nought(extension) {
            return Err(Unread::Checksum(number));
        }
        if extension[0] == DISPLAY_ID {
            display_id = display_id.or(native_gamut(extension, number)?);
        }
    }
    Ok(Colour {
        base: base_gamut(block),
        srgb_default: block[24] & FEATURE_SRGB != 0,
        display_id,
    })
}

/// The base block's gamut: each coordinate's eight high bits in bytes 27
/// to 34, its two low bits packed into bytes 25 and 26.
fn base_gamut(block: &[u8; BLOCK]) -> Gamut {
    let field =
        |high: u8, low: u8, shift: u8| (u16::from(high) << 2) | u16::from((low >> shift) & 0b11);
    Gamut {
        red: [
            field(block[27], block[25], 6),
            field(block[28], block[25], 4),
        ],
        green: [
            field(block[29], block[25], 2),
            field(block[30], block[25], 0),
        ],
        blue: [
            field(block[31], block[26], 6),
            field(block[32], block[26], 4),
        ],
        white: [
            field(block[33], block[26], 2),
            field(block[34], block[26], 0),
        ],
        denominator: 1024,
    }
}

/// The native gamut the `DisplayID` extension block `block`, the
/// `number`th, states in CIE 1931: its section's Display Parameters
/// block's, where the section is of version 2 and has one.
///
/// # Errors
///
/// [`Unread::DisplayId`] where a length runs past the section, or the
/// section past the block, or the section's checksum fails.
fn native_gamut(block: &[u8; BLOCK], number: usize) -> Result<Option<Gamut>, Unread> {
    let broken = Unread::DisplayId(number);
    // The section: version, length, product, extension count, the data
    // blocks, then its checksum, before the block's own at 127.
    let end = 5 + usize::from(block[2]);
    let section = block
        .get(1..=end)
        .filter(|_| end < BLOCK - 1)
        .ok_or(broken)?;
    if !sums_to_nought(section) {
        return Err(broken);
    }
    let mut at = 5;
    let mut gamut = None;
    // The data blocks, then padding of noughts to the section's end.
    while at < end && block[at..end].iter().any(|&byte| byte != 0) {
        let size = usize::from(block[at + 2]);
        let payload = block
            .get(at + 3..at + 3 + size)
            .filter(|_| at + 3 + size <= end)
            .ok_or(broken)?;
        let header = &block[at..at + 3];
        if block[1] >> 4 == 2
            && header[0] == DISPLAY_PARAMETERS
            && gamut.is_none()
            && let Some(chromaticities) = payload.get(9..21)
            && payload[8] & CIE_1976 == 0
        {
            gamut = Some(twelve_bit(chromaticities));
        }
        at += 3 + size;
    }
    Ok(gamut)
}

/// A gamut of four twelve-bit pairs, each x's low byte, then its high
/// four bits under y's low four, then y's high byte (`DisplayID` 2.0's
/// Display Parameters block).
fn twelve_bit(bytes: &[u8]) -> Gamut {
    let pair = |at: usize| {
        let (one, two, three) = (bytes[at], bytes[at + 1], bytes[at + 2]);
        [
            u16::from(one) | (u16::from(two & 0x0f) << 8),
            u16::from(two >> 4) | (u16::from(three) << 4),
        ]
    };
    Gamut {
        red: pair(0),
        green: pair(3),
        blue: pair(6),
        white: pair(9),
        denominator: 4096,
    }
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

    use super::{Colour, Disagreeing, Edid, Error, Gamut, HEADER, Timing, Unread, read, text};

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
                colour: Ok(Colour {
                    base: Gamut {
                        red: [0; 2],
                        green: [0; 2],
                        blue: [0; 2],
                        white: [0; 2],
                        denominator: 1024,
                    },
                    srgb_default: false,
                    display_id: None,
                }),
            }
        );
    }

    /// The fuzz corpus's EDID of `name`.
    fn corpus(name: &str) -> Vec<u8> {
        let path = format!(
            "{}/../../fuzz/corpus/read_edid/{name}",
            env!("CARGO_MANIFEST_DIR")
        );
        std::fs::read(&path).expect("a corpus file")
    }

    /// A gamut of an EDID's base block, its eight fields in 1024ths.
    fn tenths(fields: [u16; 8]) -> Gamut {
        Gamut {
            red: [fields[0], fields[1]],
            green: [fields[2], fields[3]],
            blue: [fields[4], fields[5]],
            white: [fields[6], fields[7]],
            denominator: 1024,
        }
    }

    /// Display P3, as `DisplayID`'s twelve-bit fields state it rounded.
    const P3_TWELVE: Gamut = Gamut {
        red: [2785, 1311],
        green: [1085, 2826],
        blue: [614, 246],
        white: [1281, 1348],
        denominator: 4096,
    };

    /// The colours `bytes` state, read.
    fn colour_of(bytes: &[u8]) -> Result<Colour, Unread> {
        read(bytes).expect("an EDID").colour
    }

    /// Verifies: REQ-DISPLAY-13. Technique: partition. Oracle: reference.
    /// The panel's colours from its EDID. `edid-decode`'s reading of the same
    /// files: the test laptop's narrow panel, an `iMac`'s and the Studio
    /// Display's P3 panels (linuxhw/EDID, CC-BY-4.0), each base block's
    /// chromaticities to the field.
    #[test]
    fn real_panels_state_their_gamuts_in_the_base_block() {
        let laptop = colour_of(&corpus("hp-elitebook-650-g10-panel.edid")).expect("colours");
        assert_eq!(
            laptop,
            Colour {
                base: tenths([589, 354, 355, 586, 162, 120, 321, 337]),
                srgb_default: false,
                display_id: None,
            }
        );
        assert_eq!(laptop.gamut(), Ok(laptop.base));
        let imac = colour_of(&corpus("apple-imac-appae31.edid")).expect("colours");
        assert_eq!(imac.base, tenths([696, 328, 261, 715, 152, 57, 320, 337]));
        // A DisplayID 1.2 extension states no gamut of the panel's.
        let studio = colour_of(&corpus("apple-studio-display-appae3a.edid")).expect("colours");
        assert_eq!(studio.base, tenths([696, 328, 271, 707, 154, 61, 320, 337]));
        assert_eq!(studio.display_id, None);
        // QEMU's virtual panel declares sRGB its default colour space.
        let qemu =
            colour_of(&corpus("qemu-10.0.13-virtio-gpu-1920x1200-300x190.edid")).expect("colours");
        assert!(qemu.srgb_default);
    }

    /// Verifies: REQ-DISPLAY-13. Technique: partition. Oracle: reference.
    /// `DisplayID` 2's native gamut, the finer, and a display stating two
    /// gamuts. `edid-decode`, which reads the extension's primaries as Display
    /// P3.
    #[test]
    fn a_displayid_gamut_is_taken_where_it_agrees_with_the_base_block() {
        let two = corpus("displayid-2-states-another-gamut.edid");
        let colour = colour_of(&two).expect("colours");
        assert_eq!(colour.display_id, Some(P3_TWELVE));
        assert_eq!(colour.gamut(), Err(Disagreeing));
        assert_eq!(
            Disagreeing.to_string(),
            "the EDID's base block and its DisplayID extension state different gamuts"
        );
        // The base block stating P3 too, as the Studio Display's does.
        let mut agreeing = two.clone();
        agreeing[25..35].copy_from_slice(&corpus("apple-studio-display-appae3a.edid")[25..35]);
        let base = sealed(agreeing[..128].to_vec());
        agreeing[..128].copy_from_slice(&base);
        assert_eq!(
            colour_of(&agreeing).expect("colours").gamut(),
            Ok(P3_TWELVE)
        );
    }

    /// `bytes`'s extension block `number` with its checksum made.
    fn resealed(mut bytes: Vec<u8>, number: usize) -> Vec<u8> {
        let block = number * 128;
        let sealed = sealed(bytes[block..block + 128].to_vec());
        bytes[block..block + 128].copy_from_slice(&sealed);
        bytes
    }

    /// Verifies: REQ-DISPLAY-13. Technique: partition, boundary. Oracle: specification.
    /// A broken extension: its colours refused whole, the monitor still known.
    /// (each block's checksum; `DisplayID` 2.0's section and data block lengths
    /// and its section's checksum).
    #[test]
    fn a_broken_extension_leaves_the_colours_unread_and_the_monitor_known() {
        let two = corpus("displayid-2-states-another-gamut.edid");
        // Named but not there.
        let mut cut = two[..128].to_vec();
        cut.extend_from_slice(&two[128..200]);
        let edid = read(&cut).expect("the base block reads");
        assert_eq!(edid.colour, Err(Unread::Missing { named: 1, held: 0 }));
        assert_eq!(edid.manufacturer, "AUO");
        // A byte of the extension changed.
        let mut flipped = two.clone();
        flipped[128 + 20] ^= 1;
        assert_eq!(colour_of(&flipped), Err(Unread::Checksum(1)));
        // The section's checksum, the block's made anew.
        let mut section = two.clone();
        section[128 + 37] ^= 1;
        assert_eq!(colour_of(&resealed(section, 1)), Err(Unread::DisplayId(1)));
        // A data block longer than the section, the section's sum kept.
        let mut long = two.clone();
        long[128 + 7] += 1;
        long[128 + 37] -= 1;
        assert_eq!(colour_of(&resealed(long, 1)), Err(Unread::DisplayId(1)));
        // A section longer than the block.
        let mut past = two.clone();
        past[128 + 2] = 122;
        assert_eq!(colour_of(&resealed(past, 1)), Err(Unread::DisplayId(1)));
        assert_eq!(
            Unread::Missing { named: 2, held: 1 }.to_string(),
            "the EDID names 2 extension blocks and holds 1"
        );
        assert_eq!(
            Unread::Checksum(1).to_string(),
            "the EDID's extension block 1 fails its checksum"
        );
        assert_eq!(
            Unread::DisplayId(2).to_string(),
            "the DisplayID section of the EDID's extension block 2 is broken"
        );
    }

    /// Verifies: REQ-DISPLAY-13. Technique: partition. Oracle: specification.
    /// What `DisplayID` states that is no CIE 1931 gamut of the panel's.
    /// (`DisplayID` 2.0's Display Parameters block: bit 6 of its feature byte
    /// says CIE 1976).
    #[test]
    fn a_displayid_gamut_in_cie_1976_or_of_version_one_is_not_taken() {
        let two = corpus("displayid-2-states-another-gamut.edid");
        let without = |change: &dyn Fn(&mut Vec<u8>)| {
            let mut bytes = two.clone();
            change(&mut bytes);
            // The section's sum made by its own checksum byte, after its
            // data blocks.
            let end = 128 + 5 + usize::from(bytes[128 + 2]);
            let section: u8 = bytes[129..end]
                .iter()
                .fold(0_u8, |sum, &byte| sum.wrapping_add(byte));
            bytes[end] = 0_u8.wrapping_sub(section);
            colour_of(&resealed(bytes, 1)).expect("colours").display_id
        };
        assert_eq!(without(&|bytes| bytes[128 + 16] |= 0x40), None);
        assert_eq!(without(&|bytes| bytes[128 + 1] = 0x13), None);
        // A shorter Display Parameters block: no chromaticities.
        assert_eq!(
            without(&|bytes| {
                bytes[128 + 7] = 8;
                bytes[128 + 2] = 11;
            }),
            None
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
