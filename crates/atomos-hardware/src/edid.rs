// SPDX-License-Identifier: Apache-2.0

//! A display's EDID: VESA's Enhanced Extended Display Identification Data
//! (E-EDID, release A revision 2, its base block of structure 1.4, which a
//! block of 1.3 is read as), as the kernel hands it over in a connector's
//! `EDID` property and in `/sys/class/drm/<connector>/edid` -- the one
//! reader of it, which the compositor reads a monitor with and the
//! hardware test harness reads and scrubs a captured one with.
//!
//! The base block is 128 bytes: the fixed header (bytes 0 to 7); the
//! vendor and product identification (8 to 17) -- the manufacturer's PNP
//! ID as three letters of five bits each, big-endian, the product code and
//! the serial number, both little-endian; the screen's size in whole
//! centimetres (21 and 22); four 18-byte descriptors (54 to 125), of which
//! the first is the preferred timing where it is a detailed timing, and a
//! display descriptor -- its first two bytes nought -- says by its tag
//! (byte 3) what its text (bytes 5 to 17: up to thirteen ASCII characters,
//! a line feed after them and spaces after that) is: `0xfc` the product's
//! name, `0xff` its serial number; the count of extension blocks after it
//! (126), and the byte that makes the block's bytes sum to nought (127).
//!
//! The bytes come from the display, or from whatever sits in its cable,
//! and are trusted for nothing. [`read`] takes any bytes and holds them
//! to the rules that make an EDID at all -- the header, the base block's
//! checksum, whole blocks, at least as many as the base block counts --
//! and refuses the rest whole; the fuzz target `read_edid` holds it to
//! that. More blocks than the count are kept: the kernel reads as many as
//! an HDMI Forum EDID Extension Override says, which the count of the base
//! block does not. What is read of a valid block is read under the rules
//! of the format alone: a text is printable ASCII, a size in millimetres
//! is one of two sides that are both there. Extension blocks are counted
//! and kept, and read for the display's colours alone.
//!
//! [`Edid::colour`] reads the colours a display states of itself (decision
//! 0430): the base block's gamut -- each chromaticity ten bits, its eight
//! high bits in bytes 27 to 34 and its two low bits packed into bytes 25
//! and 26 -- and its feature byte's bit that declares sRGB the default
//! colour space (byte 24, bit 2); and the native gamut a `DisplayID` 2
//! extension's Display Parameters block states, twelve bits a coordinate.
//! Each extension block is read under its own checksum, and a `DisplayID`
//! section under its own checksum and lengths: one that fails leaves the
//! colours unread whole ([`Unread`]) -- the display is still known by its
//! base block, and no colour is taken from a block that may be anything.
//! Of the extensions, `DisplayID` 2's Display Parameters block alone says
//! anything of the panel's colours: CTA-861's Colorimetry block names the
//! colorimetries the display accepts in a signal, which atomos never
//! sends (HDR output and its signalling are out, D-20261225-0414-6), and
//! `DisplayID` 1's Color Characteristics block names primaries and white
//! points of temporal or spatial colour without saying which the panel's
//! native ones are.
//!
//! [`Edid::scrubbed`] takes out what identifies the one display among its
//! kind -- its serial number made nought, each serial-number descriptor's
//! text `0` -- and makes the checksum again, so that the result reads as
//! the same display in every other respect (decision 0263's capture). An
//! EDID with a `DisplayID` extension is refused instead: the extension's
//! Product Identification data block holds a serial of its own, which
//! this reader does not read.

use std::ops::Range;

/// The bytes every EDID begins with.
pub const HEADER: [u8; 8] = [0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00];

/// The length of a block, the base block and each extension block alike.
pub const BLOCK: usize = 128;

/// The tag of a `DisplayID` extension block (VESA E-EDID 1.4, A.2).
pub const DISPLAY_ID: u8 = 0x70;

/// Where the manufacturer's PNP ID is.
const MANUFACTURER: Range<usize> = 8..10;

/// Where the product code is.
const PRODUCT: Range<usize> = 10..12;

/// Where the serial number is.
const SERIAL: Range<usize> = 12..16;

/// Where the screen's size across and down is, in whole centimetres.
const CENTIMETRES: Range<usize> = 21..23;

/// Where the four descriptors are.
const DESCRIPTORS: Range<usize> = 54..126;

/// The length of a descriptor.
const DESCRIPTOR: usize = 18;

/// Where a display descriptor's text is, within the descriptor.
const TEXT: Range<usize> = 5..18;

/// The tag of the display descriptor that holds the product's name.
const NAME_TAG: u8 = 0xfc;

/// The tag of the display descriptor that holds the serial number as text.
const SERIAL_TAG: u8 = 0xff;

/// Where the base block counts the extension blocks after it.
const EXTENSIONS: usize = 126;

/// Where the checksum is: the last byte of the base block.
const CHECKSUM: usize = BLOCK - 1;

/// Where the feature support byte is.
const FEATURES: usize = 24;

/// The feature byte's bit that says sRGB is the display's default colour
/// space.
const FEATURE_SRGB: u8 = 0x04;

/// A `DisplayID` 2 data block's tag: the display's parameters.
const DISPLAY_PARAMETERS: u8 = 0x21;

/// The Display Parameters block's feature bit that says its chromaticities
/// are CIE 1976 u'v', not 1931 xy.
const CIE_1976: u8 = 0x40;

/// How far a `DisplayID` gamut may lie from the base block's and still be
/// the same, in 4096ths: two of the base block's ten-bit steps, one for
/// each field's rounding.
const AGREEING: u16 = 8;

/// The letters of a PNP ID, the five bits `1` to `26`.
const LETTERS: &[u8; 26] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ";

/// Why bytes are not an EDID, or not one that may be scrubbed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// Shorter than its base block.
    #[error("an EDID of {0} bytes is shorter than its base block of 128")]
    Short(usize),
    /// Not the fixed header.
    #[error("the EDID does not begin with its fixed header")]
    Header,
    /// The base block's bytes do not sum to nought.
    #[error(
        "the bytes of the EDID's base block do not sum to nought, as its checksum must make them"
    )]
    Checksum,
    /// Not whole blocks, or fewer than the base block counts.
    #[error(
        "the EDID is {length} bytes: not whole blocks of 128, or fewer than its base block and the {extensions} extensions it counts"
    )]
    Length {
        /// Its length.
        length: usize,
        /// The extension blocks its base block counts.
        extensions: u8,
    },
    /// A `DisplayID` extension block, whose serial a scrub does not take
    /// out ([`Edid::scrubbed`] alone).
    #[error(
        "the EDID's extension block {0} is DisplayID's, whose own serial is not taken out: it is not kept"
    )]
    DisplayId(usize),
}

/// An EDID that [`read`] took: its base block and its extension blocks,
/// whole, as they were handed over.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Edid {
    bytes: Vec<u8>,
}

/// A detailed timing, the one a display prefers, as the first descriptor
/// of its base block writes it: the fields of VESA's Detailed Timing
/// Definition that say a mode's picture, its blanking and its clock, by
/// the standard's names. The porches, the sync pulses, the borders and the
/// sync's kind are not read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Timing {
    /// The pixel clock, in units of ten kilohertz (bytes 0 and 1).
    pub pixel_clock: u16,
    /// The horizontal addressable video, in pixels: the picture's width.
    pub horizontal_addressable: u16,
    /// The horizontal blanking, in pixels.
    pub horizontal_blanking: u16,
    /// The vertical addressable video, in lines: the picture's height, or
    /// for an interlaced timing one field's, half of it.
    pub vertical_addressable: u16,
    /// The vertical blanking, in lines; of one field for an interlaced
    /// timing.
    pub vertical_blanking: u16,
    /// Whether each frame is sent as two fields (byte 17, bit 7).
    pub interlaced: bool,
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

/// The colours a display states of itself ([`Edid::colour`]).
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
    /// An extension block's bytes do not sum to nought.
    #[error("the EDID's extension block {0} fails its checksum")]
    Checksum(usize),
    /// A `DisplayID` section's checksum fails, or its length or a data
    /// block's runs past it.
    #[error("the DisplayID section of the EDID's extension block {0} is broken")]
    DisplayId(usize),
}

/// `bytes` read as an EDID: refused where they are shorter than a base
/// block, do not begin with the header, have a base block whose checksum
/// fails, or are not whole blocks at least as many as the base block
/// counts.
///
/// # Errors
///
/// [`Error::Short`], [`Error::Header`], [`Error::Checksum`] or
/// [`Error::Length`], for each of those.
pub fn read(bytes: &[u8]) -> Result<Edid, Error> {
    let Some(base) = bytes.get(..BLOCK) else {
        return Err(Error::Short(bytes.len()));
    };
    if !base.starts_with(&HEADER) {
        return Err(Error::Header);
    }
    if sum(base) != 0 {
        return Err(Error::Checksum);
    }
    let extensions = base[EXTENSIONS];
    let counted = BLOCK * (1 + usize::from(extensions));
    if !bytes.len().is_multiple_of(BLOCK) || bytes.len() < counted {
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
    /// The manufacturer's PNP ID, three capital letters (`AUO` for AU
    /// Optronics); `?` in the place of a letter whose five bits name none.
    #[must_use]
    pub fn manufacturer(&self) -> String {
        let code = u16::from_be_bytes([
            self.bytes[MANUFACTURER.start],
            self.bytes[MANUFACTURER.start + 1],
        ]);
        // Bit 15 is reserved; bits 14 to 10, 9 to 5 and 4 to 0 are the
        // three letters, each 1 for `A` to 26 for `Z`.
        [code >> 10, code >> 5, code]
            .into_iter()
            .map(|bits| match usize::from(bits & 0b1_1111) {
                at @ 1..=26 => char::from(LETTERS[at - 1]),
                _ => '?',
            })
            .collect()
    }

    /// The manufacturer's product code.
    #[must_use]
    pub fn product(&self) -> u16 {
        u16::from_le_bytes([self.bytes[PRODUCT.start], self.bytes[PRODUCT.start + 1]])
    }

    /// The serial number; none where it is nought, which says the display
    /// gives none.
    #[must_use]
    pub fn serial(&self) -> Option<u32> {
        let serial = u32::from_le_bytes([
            self.bytes[SERIAL.start],
            self.bytes[SERIAL.start + 1],
            self.bytes[SERIAL.start + 2],
            self.bytes[SERIAL.start + 3],
        ]);
        (serial != 0).then_some(serial)
    }

    /// The product's name, the text of the first name descriptor that
    /// holds any.
    #[must_use]
    pub fn product_name(&self) -> Option<String> {
        self.texts(NAME_TAG).next()
    }

    /// The text of each serial-number descriptor that holds any, in the
    /// order of the descriptors.
    #[must_use]
    pub fn serial_texts(&self) -> Vec<String> {
        self.texts(SERIAL_TAG).collect()
    }

    /// How large the picture is, in millimetres, across and then down.
    /// The preferred timing's image size is taken first, where both its
    /// sides are above nought; then the base block's screen size, in whole
    /// centimetres, where both of those are; else none -- a base block
    /// with one side nought writes an aspect ratio there, not a size.
    #[must_use]
    pub fn size_millimetres(&self) -> Option<(u32, u32)> {
        // The image size of a detailed timing: bytes 12 and 13, with their
        // high four bits in the two halves of byte 14.
        if let Some(field) = self.detailed_timing() {
            let image = (
                twelve_bits(field[12], field[14] >> 4),
                twelve_bits(field[13], field[14]),
            );
            if let (wide @ 1.., high @ 1..) = image {
                return Some((u32::from(wide), u32::from(high)));
            }
        }
        match (
            self.bytes[CENTIMETRES.start],
            self.bytes[CENTIMETRES.end - 1],
        ) {
            (wide @ 1.., high @ 1..) => Some((10 * u32::from(wide), 10 * u32::from(high))),
            _ => None,
        }
    }

    /// The timing the display prefers, its native one: the first
    /// descriptor, where it is a detailed timing.
    #[must_use]
    pub fn preferred(&self) -> Option<Timing> {
        let field = self.detailed_timing()?;
        // Bytes 2 to 4 hold the two horizontal fields, 5 to 7 the two
        // vertical ones: the low eight bits of each, then their high four
        // bits as the upper and the lower nibble of one byte.
        Some(Timing {
            pixel_clock: u16::from_le_bytes([field[0], field[1]]),
            horizontal_addressable: twelve_bits(field[2], field[4] >> 4),
            horizontal_blanking: twelve_bits(field[3], field[4]),
            vertical_addressable: twelve_bits(field[5], field[7] >> 4),
            vertical_blanking: twelve_bits(field[6], field[7]),
            interlaced: field[17] >> 7 == 1,
        })
    }

    /// The colours the display states: the base block's gamut and its
    /// sRGB bit, and the native gamut of the first `DisplayID` 2
    /// extension that states one.
    ///
    /// # Errors
    ///
    /// [`Unread::Checksum`] where an extension block's checksum fails,
    /// [`Unread::DisplayId`] where a `DisplayID` section's does or one of
    /// its lengths runs past it; each names the block by its place (1 the
    /// first after the base block).
    pub fn colour(&self) -> Result<Colour, Unread> {
        let (blocks, _) = self.bytes.as_chunks::<BLOCK>();
        let mut display_id = None;
        for (number, extension) in blocks.iter().enumerate().skip(1) {
            if sum(extension) != 0 {
                return Err(Unread::Checksum(number));
            }
            if extension[0] == DISPLAY_ID {
                display_id = display_id.or(native_gamut(extension, number)?);
            }
        }
        Ok(Colour {
            base: self.base_gamut(),
            srgb_default: self.bytes[FEATURES] & FEATURE_SRGB != 0,
            display_id,
        })
    }

    /// The extension blocks after the base block: as many as it counts,
    /// or more.
    #[must_use]
    pub fn extensions(&self) -> usize {
        self.bytes.len() / BLOCK - 1
    }

    /// Its bytes, as they were read.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Its bytes, as they were read.
    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }

    /// The EDID with what identifies the one display taken out: its serial
    /// number nought, each serial-number descriptor's text `0`, the base
    /// block's checksum made again; every other byte, of the base block
    /// and of each extension block, as it was.
    ///
    /// # Errors
    ///
    /// [`Error::DisplayId`] where an extension block is `DisplayID`'s, the
    /// first such block named by its place (1 the first after the base
    /// block).
    pub fn scrubbed(&self) -> Result<Self, Error> {
        if let Some(at) = self
            .bytes
            .as_chunks::<BLOCK>()
            .0
            .iter()
            .skip(1)
            .position(|block| block[0] == DISPLAY_ID)
        {
            return Err(Error::DisplayId(at + 1));
        }
        let mut bytes = self.bytes.clone();
        bytes[SERIAL].fill(0);
        for descriptor in bytes[DESCRIPTORS].as_chunks_mut::<DESCRIPTOR>().0 {
            if is_display_descriptor(descriptor, SERIAL_TAG) {
                let text = &mut descriptor[TEXT];
                text.fill(b' ');
                text[..2].copy_from_slice(b"0\n");
            }
        }
        bytes[CHECKSUM] = 0_u8.wrapping_sub(sum(&bytes[..CHECKSUM]));
        Ok(Self { bytes })
    }

    /// The base block's gamut: each coordinate's eight high bits in bytes
    /// 27 to 34, its two low bits packed into bytes 25 and 26.
    fn base_gamut(&self) -> Gamut {
        let block = &self.bytes;
        let field = |high: u8, low: u8, shift: u8| {
            (u16::from(high) << 2) | u16::from((low >> shift) & 0b11)
        };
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

    /// The first descriptor, where it is a detailed timing: its pixel
    /// clock, its first two bytes, is not nought.
    fn detailed_timing(&self) -> Option<&[u8]> {
        let first = &self.bytes[DESCRIPTORS.start..DESCRIPTORS.start + DESCRIPTOR];
        (!first.starts_with(&[0, 0])).then_some(first)
    }

    /// The text of each display descriptor of `tag` that holds any.
    fn texts(&self, tag: u8) -> impl Iterator<Item = String> {
        self.bytes[DESCRIPTORS]
            .as_chunks::<DESCRIPTOR>()
            .0
            .iter()
            .filter(move |descriptor| is_display_descriptor(descriptor.as_slice(), tag))
            .filter_map(|descriptor| text(&descriptor[TEXT]))
    }
}

impl Timing {
    /// The pixel clock in kilohertz.
    #[must_use]
    pub fn pixel_clock_khz(&self) -> u32 {
        u32::from(self.pixel_clock) * 10
    }

    /// The pixels of a line, the addressable ones and the blanking.
    #[must_use]
    pub fn horizontal_total(&self) -> u32 {
        u32::from(self.horizontal_addressable) + u32::from(self.horizontal_blanking)
    }

    /// The picture's height in lines: the vertical addressable video, the
    /// two fields' together for an interlaced timing. The kernel makes a
    /// mode of an interlaced detailed timing so for CEA-861's interlaced
    /// sizes (1080i, 480i and 576i, in `drm_mode_do_interlace_quirk`) and
    /// leaves one of any other size at a field's lines, which this height
    /// then does not match.
    #[must_use]
    pub fn frame_lines(&self) -> u16 {
        let fields = if self.interlaced { 2 } else { 1 };
        self.vertical_addressable.saturating_mul(fields)
    }

    /// The lines of a frame, or of a field for an interlaced timing, the
    /// addressable ones and the blanking.
    #[must_use]
    pub fn vertical_total(&self) -> u32 {
        u32::from(self.vertical_addressable) + u32::from(self.vertical_blanking)
    }

    /// How many frames a second it shows -- fields, for an interlaced
    /// timing, as the kernel says a mode's rate --, in thousandths of a
    /// hertz: the pixels a second over the pixels a frame. Nought for a
    /// frame of no pixels; `u32::MAX` where the rate does not fit.
    #[must_use]
    pub fn refresh_millihertz(&self) -> u32 {
        // Ten kilohertz are ten million millihertz.
        let millihertz = u64::from(self.pixel_clock) * 10_000_000;
        let frame = u64::from(self.horizontal_total()) * u64::from(self.vertical_total());
        if frame == 0 {
            return 0;
        }
        (millihertz / frame).try_into().unwrap_or(u32::MAX)
    }
}

/// The bytes of `block` summed, as its checksum sums them: modulo 256.
fn sum(block: &[u8]) -> u8 {
    block
        .iter()
        .fold(0, |total, &byte| total.wrapping_add(byte))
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
        .filter(|_| end < CHECKSUM)
        .ok_or(broken)?;
    if sum(section) != 0 {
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
        if block[1] >> 4 == 2
            && block[at] == DISPLAY_PARAMETERS
            && gamut.is_none()
            && let Some(chromaticities) = payload.get(9..21)
            && payload[8] & CIE_1976 == 0
        {
            gamut = Some(display_id_gamut(chromaticities));
        }
        at += 3 + size;
    }
    Ok(gamut)
}

/// A gamut of four twelve-bit pairs, each x's low byte, then its high
/// four bits under y's low four, then y's high byte (`DisplayID` 2.0's
/// Display Parameters block).
fn display_id_gamut(bytes: &[u8]) -> Gamut {
    let pair = |at: usize| {
        let (one, two, three) = (bytes[at], bytes[at + 1], bytes[at + 2]);
        [
            twelve_bits(one, two),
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

/// A twelve-bit field whose low eight bits are `low` and whose high four
/// are the low four of `high`, as a detailed timing writes each length.
fn twelve_bits(low: u8, high: u8) -> u16 {
    (u16::from(high & 0x0f) << 8) | u16::from(low)
}

/// Whether `descriptor` is a display descriptor -- its first two bytes
/// nought, where a detailed timing has its pixel clock -- of `tag`.
fn is_display_descriptor(descriptor: &[u8], tag: u8) -> bool {
    descriptor.starts_with(&[0, 0]) && descriptor[3] == tag
}

/// A display descriptor's `field` as text: up to its line feed, the
/// printable ASCII characters alone, the spaces before and after them
/// taken off; none where none is left.
fn text(field: &[u8]) -> Option<String> {
    let ended = field
        .iter()
        .position(|&byte| byte == b'\n')
        .map_or(field, |end| &field[..end]);
    let printable: String = ended
        .iter()
        .filter(|byte| (b' '..=b'~').contains(*byte))
        .map(|&byte| char::from(byte))
        .collect();
    match printable.trim_matches(' ') {
        "" => None,
        trimmed => Some(trimmed.into()),
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{any, prop, prop_assert, prop_assert_eq, proptest};

    use super::{
        BLOCK, Colour, DISPLAY_ID, Disagreeing, Edid, Error, Gamut, HEADER, Timing, Unread, read,
        sum, text,
    };

    // The base block of the test laptop's panel, an AU Optronics one of an
    // HP EliteBook 650 G10, as `capture display` took it from
    // `/sys/class/drm/card1-eDP-1/edid` -- its serial already nought (the
    // fuzz target `read_edid` starts from it too).
    const ELITEBOOK: [u8; BLOCK] = [
        0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00, 0x06, 0xaf, 0xa3, 0x3d, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x1f, 0x01, 0x04, 0x95, 0x22, 0x13, 0x78, 0x03, 0x6e, 0x85, 0x93, 0x58, 0x58,
        0x92, 0x28, 0x1e, 0x50, 0x54, 0x00, 0x00, 0x00, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01,
        0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x96, 0x37, 0x80, 0xc8, 0x70, 0x38,
        0x26, 0x40, 0x6c, 0x30, 0xaa, 0x00, 0x58, 0xc2, 0x10, 0x00, 0x00, 0x18, 0x0f, 0x25, 0x80,
        0xc8, 0x70, 0x38, 0x26, 0x40, 0x6c, 0x30, 0xaa, 0x00, 0x58, 0xc2, 0x10, 0x00, 0x00, 0x18,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x10, 0x40, 0xff, 0x0f, 0x3c, 0x7d, 0x0f,
        0x13, 0x28, 0x7d, 0x20, 0x20, 0x20, 0x00, 0x49,
    ];

    /// A made-up panel's detailed timing, written field by field as VESA's
    /// Detailed Timing Definition lays them out: 2560 by 1600 with reduced
    /// blanking -- a pixel clock of 268.5 megahertz (26 850 in units of ten
    /// kilohertz, bytes 0 and 1, low byte first), 160 pixels and 46 lines
    /// of blanking -- a front porch and sync pulse of 48 and 32 pixels and
    /// of 3 and 6 lines, an image of 345 by 215 millimetres, no border,
    /// digital separate sync with the vertical one positive.
    const TIMING: [u8; 18] = [
        0xe2, 0x68, // 26 850
        0x00, 0xa0, 0xa0, // 0x_a00 and 0x_0a0: 2560 and 160
        0x40, 0x2e, 0x60, // 0x_640 and 0x_02e: 1600 and 46
        0x30, 0x20, 0x36, 0x00, // the porches and pulses
        0x59, 0xd7, 0x10, // 0x_159 and 0x_0d7: 345 and 215
        0x00, 0x00, // the borders
        0x1c, // the flags
    ];

    /// [`TIMING`] as read.
    const NATIVE: Timing = Timing {
        pixel_clock: 26_850,
        horizontal_addressable: 2560,
        horizontal_blanking: 160,
        vertical_addressable: 1600,
        vertical_blanking: 46,
        interlaced: false,
    };

    /// What a test reads of an EDID: everything but its bytes.
    type Facts = (
        String,
        u16,
        Option<u32>,
        Option<String>,
        Vec<String>,
        Option<(u32, u32)>,
        Option<Timing>,
        usize,
    );

    fn what(edid: &Edid) -> Facts {
        (
            edid.manufacturer(),
            edid.product(),
            edid.serial(),
            edid.product_name(),
            edid.serial_texts(),
            edid.size_millimetres(),
            edid.preferred(),
            edid.extensions(),
        )
    }

    /// What a test reads of an EDID but its serial number and its
    /// serial-number texts: what a scrub keeps.
    fn kept(edid: &Edid) -> Facts {
        let mut facts = what(edid);
        (facts.2, facts.4) = (None, Vec::new());
        facts
    }

    /// `bytes` with byte 127 set so that the base block sums to nought
    /// modulo 256, as VESA's checksum wants.
    fn checksummed(mut bytes: Vec<u8>) -> Vec<u8> {
        bytes[BLOCK - 1] = 0;
        let mut total = 0_u8;
        for byte in &bytes[..BLOCK] {
            total = total.wrapping_add(*byte);
        }
        bytes[BLOCK - 1] = total.wrapping_neg();
        bytes
    }

    /// The display descriptor of `tag` holding `text`, ended and padded as
    /// the format says.
    fn descriptor(tag: u8, text: &[u8]) -> [u8; 18] {
        let mut descriptor = [b' '; 18];
        descriptor[..5].copy_from_slice(&[0, 0, 0, tag, 0]);
        descriptor[5..5 + text.len()].copy_from_slice(text);
        if text.len() < 13 {
            descriptor[5 + text.len()] = b'\n';
        }
        descriptor
    }

    /// A base block made by `manufacturer` (three capitals), its product
    /// `product` and serial `serial`, its screen `centimetres`, its four
    /// descriptors `descriptors`, counting `extensions` blocks that follow
    /// it, all nought; its checksum right.
    fn block(
        manufacturer: [u8; 3],
        product: u16,
        serial: u32,
        centimetres: (u8, u8),
        descriptors: [[u8; 18]; 4],
        extensions: u8,
    ) -> Vec<u8> {
        let mut bytes = vec![0_u8; BLOCK * (1 + usize::from(extensions))];
        bytes[..8].copy_from_slice(&HEADER);
        let letter = |at: usize| u16::from(manufacturer[at] - b'A' + 1);
        let code = (letter(0) << 10) | (letter(1) << 5) | letter(2);
        bytes[8..10].copy_from_slice(&code.to_be_bytes());
        bytes[10..12].copy_from_slice(&product.to_le_bytes());
        bytes[12..16].copy_from_slice(&serial.to_le_bytes());
        // Structure 1.4.
        bytes[18..20].copy_from_slice(&[1, 4]);
        bytes[21] = centimetres.0;
        bytes[22] = centimetres.1;
        for (at, descriptor) in descriptors.iter().enumerate() {
            bytes[54 + 18 * at..72 + 18 * at].copy_from_slice(descriptor);
        }
        bytes[126] = extensions;
        checksummed(bytes)
    }

    /// A panel made up for the tests: maker `XQZ` (three letters picked
    /// for no maker), product 0x5a17, 35 by 22 centimetres, its preferred
    /// timing [`TIMING`], its serial as text, and a name of the whole
    /// thirteen bytes, so no line feed.
    fn panel(serial: u32, extensions: u8) -> Vec<u8> {
        block(
            *b"XQZ",
            0x5a17,
            serial,
            (35, 22),
            [
                TIMING,
                descriptor(0xff, b"XQZ-SN-0042"),
                descriptor(0xfc, b"TEST PANEL 14"),
                descriptor(0x10, b""),
            ],
            extensions,
        )
    }

    /// Verifies: R22.41. Technique: partition. Oracle: specification.
    #[test]
    fn the_test_laptop_s_captured_base_block_reads_as_au_optronics_1920_by_1080() {
        let edid = read(&ELITEBOOK).expect("an EDID");
        let native = Timing {
            pixel_clock: 14_230,
            horizontal_addressable: 1920,
            horizontal_blanking: 200,
            vertical_addressable: 1080,
            vertical_blanking: 38,
            interlaced: false,
        };
        assert_eq!(
            what(&edid),
            (
                String::from("AUO"),
                0x3da3,
                None,
                None,
                Vec::new(),
                Some((344, 194)),
                Some(native),
                0
            )
        );
        // 142.3 MHz over 2120 by 1118.
        assert_eq!(
            (
                native.pixel_clock_khz(),
                native.horizontal_total(),
                native.vertical_total()
            ),
            (142_300, 2120, 1118)
        );
        assert_eq!(native.refresh_millihertz(), 60_038);
        // Nothing of it identifies the one panel: scrubbed, it is itself.
        let scrubbed = edid.scrubbed().expect("scrubbed");
        assert_eq!(scrubbed.as_bytes(), ELITEBOOK);
        assert_eq!(scrubbed.into_bytes(), ELITEBOOK.to_vec());
    }

    /// Verifies: R22.41. Technique: partition. Oracle: specification.
    #[test]
    fn a_laptop_panel_s_descriptors_and_timing_read_as_they_were_written() {
        let edid = read(&panel(0x1234_5678, 0)).expect("an EDID");
        assert_eq!(
            what(&edid),
            (
                String::from("XQZ"),
                0x5a17,
                Some(0x1234_5678),
                Some(String::from("TEST PANEL 14")),
                vec![String::from("XQZ-SN-0042")],
                Some((345, 215)),
                Some(NATIVE),
                0
            )
        );
    }

    /// Verifies: R22.41. Technique: partition. Oracle: specification.
    #[test]
    fn a_size_falls_back_to_whole_centimetres_and_an_aspect_ratio_is_none() {
        let mut timing = TIMING;
        timing[12..15].fill(0);
        let descriptors = [
            timing,
            descriptor(0x10, b""),
            descriptor(0x10, b""),
            descriptor(0x10, b""),
        ];
        let edid = read(&block(*b"XQZ", 1, 0, (35, 22), descriptors, 0)).expect("an EDID");
        assert_eq!(edid.size_millimetres(), Some((350, 220)));
        // One side of the timing's alone is no size either.
        timing[12] = 0x59;
        let descriptors = [
            timing,
            descriptor(0x10, b""),
            descriptor(0x10, b""),
            descriptor(0x10, b""),
        ];
        let edid = read(&block(*b"XQZ", 1, 0, (35, 22), descriptors, 0)).expect("an EDID");
        assert_eq!(edid.size_millimetres(), Some((350, 220)));
        // One of the block's two alone is an aspect ratio: no size.
        let edid = read(&block(*b"XQZ", 1, 0, (0, 22), descriptors, 0)).expect("an EDID");
        assert_eq!(edid.size_millimetres(), None);
        let edid = read(&block(*b"XQZ", 1, 0, (35, 0), descriptors, 0)).expect("an EDID");
        assert_eq!(edid.size_millimetres(), None);
    }

    /// Verifies: R22.41. Technique: partition. Oracle: specification.
    #[test]
    fn a_detailed_timing_after_a_display_descriptor_is_not_the_preferred_one() {
        // VESA: the preferred timing is the first descriptor's, or none.
        let descriptors = [
            descriptor(0xfc, b"DESK"),
            TIMING,
            descriptor(0x10, b""),
            descriptor(0x10, b""),
        ];
        let edid = read(&block(*b"ZXQ", 0x0b1a, 0, (60, 34), descriptors, 0)).expect("an EDID");
        assert_eq!(
            (
                edid.preferred(),
                edid.size_millimetres(),
                edid.product_name()
            ),
            (None, Some((600, 340)), Some(String::from("DESK")))
        );
    }

    /// Verifies: R22.41. Technique: partition. Oracle: specification.
    #[test]
    fn bit_7_of_the_flags_byte_says_a_timing_is_interlaced_and_its_lines_are_a_field_s() {
        // 1920 by 1080 interlaced at 60 fields a second: 74.25 MHz, 280
        // pixels of blanking, 540 lines a field and 22 of blanking.
        let mut field = TIMING;
        field[..8].copy_from_slice(&[0x01, 0x1d, 0x80, 0x18, 0x71, 0x1c, 0x16, 0x20]);
        field[17] = 0x9e;
        let descriptors = [
            field,
            descriptor(0x10, b""),
            descriptor(0x10, b""),
            descriptor(0x10, b""),
        ];
        let edid = read(&block(*b"ZXQ", 7, 0, (0, 0), descriptors, 0)).expect("an EDID");
        let interlaced = Timing {
            pixel_clock: 7425,
            horizontal_addressable: 1920,
            horizontal_blanking: 280,
            vertical_addressable: 540,
            vertical_blanking: 22,
            interlaced: true,
        };
        assert_eq!(edid.preferred(), Some(interlaced));
        assert_eq!(interlaced.frame_lines(), 1080);
        // 74 250 000 over 2200 by 562: a field each 16.65 ms.
        assert_eq!(interlaced.refresh_millihertz(), 60_053);
        // The same bit clear: the lines are the frame's.
        assert_eq!(NATIVE.frame_lines(), 1600);
    }

    /// Verifies: R22.41. Technique: partition. Oracle: specification.
    #[test]
    fn the_first_name_is_the_product_s_and_every_serial_text_is_kept() {
        let descriptors = [
            descriptor(0xff, b"S-0001"),
            descriptor(0xfc, b"FIRST"),
            descriptor(0xfc, b"SECOND"),
            descriptor(0xff, b"S-0002"),
        ];
        let edid = read(&block(*b"ZXQ", 1, 0, (0, 0), descriptors, 0)).expect("an EDID");
        assert_eq!(edid.product_name().as_deref(), Some("FIRST"));
        assert_eq!(edid.serial_texts(), ["S-0001", "S-0002"]);
        // A descriptor whose third byte is not nought is a display
        // descriptor all the same: its first two bytes say so.
        let mut odd = descriptor(0xff, b"S-0003");
        odd[2] = 0x01;
        let descriptors = [
            odd,
            descriptor(0x10, b""),
            descriptor(0x10, b""),
            descriptor(0x10, b""),
        ];
        let edid = read(&block(*b"ZXQ", 1, 0, (0, 0), descriptors, 0)).expect("an EDID");
        assert_eq!(edid.serial_texts(), ["S-0003"]);
        assert_eq!(edid.product_name(), None);
    }

    /// Verifies: R22.41. Technique: partition. Oracle: specification.
    #[test]
    fn a_descriptor_s_text_is_its_bytes_from_0x20_to_0x7e_up_to_the_first_line_feed() {
        let cases: [(&[u8], Option<&str>); 8] = [
            // All thirteen bytes, so no line feed.
            (b"0123456789ABC", Some("0123456789ABC")),
            (b"PANEL A\nPANEL", Some("PANEL A")),
            (b"   CENTRED   ", Some("CENTRED")),
            // A tab and a NUL are below 0x20, 0x7f and 0xfe above 0x7e.
            (b"TAB\tNUL\x00", Some("TABNUL")),
            (b"X\x7fY\xfeZ\n", Some("XYZ")),
            (b"\x01\x02\x03\n", None),
            (b"\nAFTER", None),
            (b"", None),
        ];
        for (field, read) in cases {
            assert_eq!(text(field).as_deref(), read, "{field:?}");
        }
        // Descriptors of no such byte name nothing.
        let descriptors = [
            TIMING,
            descriptor(0xfc, b"\x01\x02"),
            descriptor(0xff, b"\t"),
            descriptor(0x10, b""),
        ];
        let edid = read(&block(*b"XQZ", 1, 0, (0, 0), descriptors, 0)).expect("an EDID");
        assert_eq!(
            (edid.product_name(), edid.serial_texts()),
            (None, Vec::new())
        );
    }

    /// Verifies: R22.41. Technique: partition. Oracle: specification.
    #[test]
    fn a_letter_of_nought_or_above_twenty_six_is_a_question_mark_and_the_top_bit_is_not_read() {
        let code = |first: u16, second: u16, third: u16| (first << 10) | (second << 5) | third;
        let maker = |code: u16| {
            let mut bytes = panel(0, 0);
            bytes[8..10].copy_from_slice(&code.to_be_bytes());
            read(&checksummed(bytes)).expect("an EDID").manufacturer()
        };
        assert_eq!(maker(code(24, 17, 26)), "XQZ");
        // Bit 15 is reserved: set, it changes no letter.
        assert_eq!(maker(0x8000 | code(24, 17, 26)), "XQZ");
        assert_eq!(maker(code(1, 26, 1)), "AZA");
        assert_eq!(maker(code(31, 5, 0)), "?E?");
        assert_eq!(maker(code(0, 0, 0)), "???");
        assert_eq!(maker(code(28, 1, 29)), "?A?");
    }

    /// Verifies: R22.41. Technique: partition. Oracle: specification.
    #[test]
    fn the_totals_add_the_blanking_and_the_rate_is_the_clock_over_a_frame() {
        assert_eq!(
            (
                NATIVE.pixel_clock_khz(),
                NATIVE.horizontal_total(),
                NATIVE.vertical_total()
            ),
            (268_500, 2720, 1646)
        );
        // 268 500 000 Hz over 2720 by 1646 pixels: 59.971 Hz.
        assert_eq!(NATIVE.refresh_millihertz(), 59_971);
        // A frame of no pixels has no rate; one of a single pixel at the
        // fastest clock, more than a u32 holds.
        let empty = Timing {
            pixel_clock: u16::MAX,
            horizontal_addressable: 0,
            horizontal_blanking: 0,
            vertical_addressable: 0,
            vertical_blanking: 1,
            interlaced: false,
        };
        assert_eq!(empty.refresh_millihertz(), 0);
        let one = Timing {
            horizontal_blanking: 1,
            ..empty
        };
        assert_eq!(one.refresh_millihertz(), u32::MAX);
        // The largest fields a descriptor holds, twelve bits each.
        let largest = Timing {
            pixel_clock: u16::MAX,
            horizontal_addressable: 0x0fff,
            horizontal_blanking: 0x0fff,
            vertical_addressable: 0x0fff,
            vertical_blanking: 0x0fff,
            interlaced: false,
        };
        assert_eq!(
            (largest.horizontal_total(), largest.vertical_total()),
            (8190, 8190)
        );
        assert_eq!(largest.refresh_millihertz(), 9770);
    }

    /// Verifies: R22.41. Technique: partition. Oracle: specification.
    #[test]
    fn bytes_that_are_no_edid_are_refused_and_the_refusal_said() {
        assert_eq!(read(&[]), Err(Error::Short(0)));
        assert_eq!(read(&ELITEBOOK[..127]), Err(Error::Short(127)));
        let mut headless = ELITEBOOK;
        headless[3] = 0xfe;
        assert_eq!(read(&checksummed(headless.to_vec())), Err(Error::Header));
        let mut changed = ELITEBOOK;
        // One bit of the preferred timing's clock, the checksum unchanged.
        changed[54] ^= 0x40;
        assert_eq!(read(&changed), Err(Error::Checksum));
        // Fewer blocks than counted, and a block cut short.
        let counted = panel(1, 2);
        assert_eq!(
            read(&counted[..2 * BLOCK]),
            Err(Error::Length {
                length: 256,
                extensions: 2
            })
        );
        let mut cut = ELITEBOOK.to_vec();
        cut.extend([0; 100]);
        assert_eq!(
            read(&cut),
            Err(Error::Length {
                length: 228,
                extensions: 0
            })
        );
        assert_eq!(
            Error::Short(3).to_string(),
            "an EDID of 3 bytes is shorter than its base block of 128"
        );
        assert_eq!(
            Error::Header.to_string(),
            "the EDID does not begin with its fixed header"
        );
        assert_eq!(
            Error::Checksum.to_string(),
            "the bytes of the EDID's base block do not sum to nought, as its checksum must make them"
        );
        assert_eq!(
            Error::Length {
                length: 256,
                extensions: 2
            }
            .to_string(),
            "the EDID is 256 bytes: not whole blocks of 128, or fewer than its base block and the 2 extensions it counts"
        );
    }

    /// Verifies: R22.41. Technique: partition. Oracle: specification.
    #[test]
    fn more_blocks_than_the_base_block_counts_are_kept_and_counted() {
        // An HDMI Forum EDID Extension Override: the kernel reads as many
        // as it says, and the base block still counts one.
        let mut bytes = panel(1, 1);
        bytes.extend([0x5c; 2 * BLOCK]);
        let edid = read(&bytes).expect("an EDID");
        assert_eq!(edid.extensions(), 3);
        assert_eq!(edid.as_bytes(), bytes);
        // Only the base block is checksummed and read: with its count of
        // extensions made 0, the same EDID reads alone.
        let mut facts = what(&edid);
        facts.7 = 0;
        assert_eq!(facts, what(&read(&panel(1, 0)).expect("an EDID")));
    }

    #[test]
    fn a_scrub_takes_out_the_serial_and_its_texts_and_keeps_everything_else() {
        let mut bytes = panel(0x1234_5678, 1);
        // A CTA-861 extension, kept as it is.
        bytes[BLOCK..BLOCK + 3].copy_from_slice(&[0x02, 0x03, 0x04]);
        let edid = read(&bytes).expect("an EDID");
        let scrubbed = edid.scrubbed().expect("scrubbed");
        let again = read(scrubbed.as_bytes()).expect("still an EDID");
        assert_eq!(again, scrubbed);
        assert_eq!(again.serial(), None);
        assert_eq!(again.serial_texts(), ["0"]);
        assert_eq!(kept(&again), kept(&edid));
        assert_eq!(scrubbed.as_bytes()[BLOCK..], bytes[BLOCK..]);
        let written = scrubbed.as_bytes();
        assert!(!written.windows(11).any(|window| window == b"XQZ-SN-0042"));
        assert!(
            !written
                .windows(4)
                .any(|window| window == 0x1234_5678_u32.to_le_bytes())
        );
        // A second scrub finds nothing more to take out.
        assert_eq!(scrubbed.scrubbed(), Ok(scrubbed.clone()));
    }

    #[test]
    fn an_edid_with_a_display_id_extension_is_refused_by_the_scrub() {
        // A monitor's DisplayID 1.3 extension, after a CTA-861 one: its
        // Product Identification data block (tag 0x00) holds the serial
        // 0x0bad_cafe at bytes 13 to 16 of the extension block.
        let mut bytes = panel(0x1234_5678, 2);
        bytes[BLOCK] = 0x02;
        bytes[2 * BLOCK..2 * BLOCK + 8]
            .copy_from_slice(&[DISPLAY_ID, 0x13, 0x0c, 0x00, 0x00, 0x00, 0x00, 0x0c]);
        bytes[2 * BLOCK + 13..2 * BLOCK + 17].copy_from_slice(&0x0bad_cafe_u32.to_le_bytes());
        let edid = read(&bytes).expect("an EDID");
        assert_eq!(edid.scrubbed(), Err(Error::DisplayId(2)));
        assert_eq!(
            Error::DisplayId(2).to_string(),
            "the EDID's extension block 2 is DisplayID's, whose own serial is not taken out: it is not kept"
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
        read(bytes).expect("an EDID").colour()
    }

    /// `bytes` with the checksum of block `number` (0 the base block)
    /// made.
    fn resealed(mut bytes: Vec<u8>, number: usize) -> Vec<u8> {
        let block = &mut bytes[number * BLOCK..(number + 1) * BLOCK];
        block[BLOCK - 1] = 0;
        let total = sum(block);
        block[BLOCK - 1] = total.wrapping_neg();
        bytes
    }

    /// Verifies: REQ-DISPLAY-13. Technique: partition. Oracle: reference.
    /// The panel's colours from its EDID. `edid-decode`'s reading of the same
    /// files: the test laptop's narrow panel, an `iMac`'s and the Studio
    /// Display's P3 panels (linuxhw/EDID, CC-BY-4.0), each base block's
    /// chromaticities to the field; a made-up panel's, all nought.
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
        assert_eq!(
            colour_of(&panel(0, 0)),
            Ok(Colour {
                base: tenths([0; 8]),
                srgb_default: false,
                display_id: None,
            })
        );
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
        assert_eq!(
            colour_of(&resealed(agreeing, 0)).expect("colours").gamut(),
            Ok(P3_TWELVE)
        );
    }

    /// Verifies: REQ-DISPLAY-13. Technique: partition, boundary. Oracle: specification.
    /// A broken extension: its colours refused whole, the display still known.
    /// (each block's checksum, a block past the base block's count too;
    /// `DisplayID` 2.0's section and data block lengths and its section's
    /// checksum).
    #[test]
    fn a_broken_extension_leaves_the_colours_unread_and_the_display_known() {
        let two = corpus("displayid-2-states-another-gamut.edid");
        // A byte of the extension changed.
        let mut flipped = two.clone();
        flipped[BLOCK + 20] ^= 1;
        let edid = read(&flipped).expect("the base block reads");
        assert_eq!(edid.colour(), Err(Unread::Checksum(1)));
        assert_eq!(edid.manufacturer(), "AUO");
        // A block past the count, broken.
        let mut more = two.clone();
        more.extend_from_slice(&[1; BLOCK]);
        assert_eq!(colour_of(&more), Err(Unread::Checksum(2)));
        // The section's checksum, the block's made anew.
        let mut section = two.clone();
        section[BLOCK + 37] ^= 1;
        assert_eq!(colour_of(&resealed(section, 1)), Err(Unread::DisplayId(1)));
        // A data block longer than the section, the section's sum kept.
        let mut long = two.clone();
        long[BLOCK + 7] += 1;
        long[BLOCK + 37] -= 1;
        assert_eq!(colour_of(&resealed(long, 1)), Err(Unread::DisplayId(1)));
        // A section longer than the block.
        let mut past = two.clone();
        past[BLOCK + 2] = 122;
        assert_eq!(colour_of(&resealed(past, 1)), Err(Unread::DisplayId(1)));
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
            let end = BLOCK + 5 + usize::from(bytes[BLOCK + 2]);
            let section = sum(&bytes[BLOCK + 1..end]);
            bytes[end] = 0_u8.wrapping_sub(section);
            colour_of(&resealed(bytes, 1)).expect("colours").display_id
        };
        assert_eq!(without(&|bytes| bytes[BLOCK + 16] |= 0x40), None);
        assert_eq!(without(&|bytes| bytes[BLOCK + 1] = 0x13), None);
        // A shorter Display Parameters block: no chromaticities.
        assert_eq!(
            without(&|bytes| {
                bytes[BLOCK + 7] = 8;
                bytes[BLOCK + 2] = 11;
            }),
            None
        );
    }

    /// Holds what `edid` reads to the bytes it was read from, as VESA
    /// lays them out: the product code and serial number little-endian at
    /// 10 and 12, each text a run of its descriptor's bytes, the
    /// extensions as many as the whole blocks after the base block.
    fn as_its_bytes_say(edid: &Edid) {
        let bytes = edid.as_bytes();
        assert_eq!(
            edid.product(),
            u16::from(bytes[10]) | (u16::from(bytes[11]) << 8)
        );
        let serial = bytes[12..16]
            .iter()
            .rev()
            .fold(0_u32, |serial, &byte| (serial << 8) | u32::from(byte));
        assert_eq!(edid.serial().unwrap_or(0), serial);
        let descriptors = &bytes[54..126];
        for text in edid.product_name().iter().chain(&edid.serial_texts()) {
            assert!(
                descriptors
                    .windows(text.len())
                    .any(|run| run == text.as_bytes()),
                "{text:?} is no run of a descriptor's bytes"
            );
        }
        assert!(
            edid.manufacturer()
                .chars()
                .all(|letter| letter == '?' || letter.is_ascii_uppercase())
        );
        assert_eq!((edid.extensions() + 1) * BLOCK, bytes.len());
    }

    /// The refusal VESA's rules give `bytes`, checked in the order
    /// [`read`] documents: its length, its header, its checksum, its
    /// blocks.
    fn refusal(bytes: &[u8]) -> Option<Error> {
        if bytes.len() < BLOCK {
            return Some(Error::Short(bytes.len()));
        }
        if bytes[..8] != HEADER {
            return Some(Error::Header);
        }
        if bytes[..BLOCK]
            .iter()
            .map(|&byte| u32::from(byte))
            .sum::<u32>()
            % 256
            != 0
        {
            return Some(Error::Checksum);
        }
        let blocks = bytes.len() / BLOCK;
        (blocks * BLOCK != bytes.len() || blocks <= usize::from(bytes[126])).then_some(
            Error::Length {
                length: bytes.len(),
                extensions: bytes[126],
            },
        )
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: R22.41. Technique: property. Oracle: invariant.
        /// Bytes are refused exactly where VESA's rules refuse them, by the
        /// first rule they break, and what reads is what its bytes say.
        #[test]
        fn bytes_are_refused_by_the_first_rule_they_break_and_else_read(
            blocks in 0..5_usize,
            counted in 0..5_u8,
            seed in prop::collection::vec(any::<u8>(), 4 * BLOCK),
            header in any::<bool>(),
            fix in any::<bool>(),
            cut in prop::sample::select(vec![0_usize, 1, 9, 77, 127]),
        ) {
            // Whole blocks mostly, so that most cases read; a header, a
            // count and a checksum each right or not, and some cut short.
            let mut bytes = seed[..blocks * BLOCK].to_vec();
            if blocks > 0 {
                if header {
                    bytes[..8].copy_from_slice(&HEADER);
                }
                bytes[126] = counted;
                if fix {
                    bytes = checksummed(bytes);
                }
            }
            bytes.truncate(bytes.len().saturating_sub(cut));
            match read(&bytes) {
                Ok(edid) => {
                    prop_assert_eq!(refusal(&bytes), None);
                    as_its_bytes_say(&edid);
                }
                Err(error) => prop_assert_eq!(Some(error), refusal(&bytes)),
            }
        }

        /// Any base block with its header and checksum reads, with any
        /// extension blocks it counts; scrubbed, it reads again as the
        /// same display in all but its serials -- or is refused, for a
        /// `DisplayID` extension alone.
        #[test]
        fn a_scrubbed_edid_reads_as_the_same_display_without_its_serials(
            body in prop::collection::vec(any::<u8>(), BLOCK - HEADER.len()),
            extensions in prop::collection::vec(
                prop::collection::vec(any::<u8>(), BLOCK),
                0..3,
            ),
        ) {
            let mut bytes = HEADER.to_vec();
            bytes.extend(body);
            bytes[126] = u8::try_from(extensions.len()).expect("three at most");
            let mut bytes = checksummed(bytes);
            bytes.extend(extensions.concat());
            let edid = read(&bytes).expect("an EDID");
            as_its_bytes_say(&edid);
            match edid.scrubbed() {
                Ok(scrubbed) => {
                    let again = read(scrubbed.as_bytes()).expect("a scrubbed EDID reads");
                    prop_assert_eq!(again.as_bytes().len(), bytes.len());
                    prop_assert_eq!(&again.as_bytes()[BLOCK..], &bytes[BLOCK..]);
                    prop_assert_eq!(again.serial(), None);
                    prop_assert!(again.serial_texts().iter().all(|text| text == "0"));
                    prop_assert_eq!(kept(&again), kept(&edid));
                }
                Err(error) => {
                    prop_assert!(matches!(error, Error::DisplayId(_)));
                    prop_assert!(extensions.iter().any(|block| block[0] == DISPLAY_ID));
                }
            }
        }
    }
}
