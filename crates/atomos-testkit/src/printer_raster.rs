// SPDX-License-Identifier: Apache-2.0

//! The printers' raster formats read as a printer reads them: the IPP
//! printer simulator's one decoder ([`crate::ipp`]), by which a test reads
//! back every stream atomos writes for a printer.
//!
//! It is written apart from atomos's writer (`atomos-printer-raster`),
//! PWG Raster's from PWG 5102.4's text -- the synchronisation word, the
//! 1796-byte page header of Table 1, the compression of section 4.4 -- and
//! Apple Raster's, which has no public specification, from CUPS's
//! `raster-stream.c`, the one description there is, which the writer
//! follows too; for Apple Raster, libcups's own reader is the independent
//! check (`atomos-printer-raster`'s oracle tests).
//!
//! It is strict where the formats are exact, so that a writer's mistake is
//! a refusal and not a picture a lenient printer would print anyway: every
//! reserved byte of a PWG header 0, every enumeration within its table,
//! the colour space, bits and colours one of Table 12's types, the bytes
//! of a line the standard's formula of them, every run within its line,
//! the code 128 refused in PWG Raster (it does not define it) and read in
//! Apple Raster as CUPS reads it, "white to the end of the line", and the
//! lines of every page whole. What it decodes is bounded by the caller's
//! limit, never by what a header claims.

/// A stream read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stream {
    /// Its format.
    pub format: Format,
    /// The count of pages Apple Raster's beginning states; none for PWG
    /// Raster, whose pages each say it.
    pub stated: Option<u32>,
    /// Its pages.
    pub pages: Vec<Page>,
}

/// A raster format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    /// Apple Raster.
    Apple,
    /// PWG Raster.
    Pwg,
}

/// A page read: its header and its pixels.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Page {
    /// What its header says.
    pub header: Header,
    /// Its lines, each [`Header::bytes`] long, from the first.
    pub pixels: Vec<u8>,
}

/// A page's header, each field as the format has it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Header {
    /// PWG Raster's.
    Pwg(Box<PwgHeader>),
    /// Apple Raster's.
    Apple(AppleHeader),
}

impl Header {
    /// The bytes of one uncompressed line.
    #[must_use]
    pub fn bytes(&self) -> usize {
        match self {
            Self::Pwg(header) => as_usize(header.bytes_per_line),
            Self::Apple(header) => as_usize(header.width) * usize::from(header.bits_per_pixel / 8),
        }
    }

    /// The page's height in lines.
    #[must_use]
    pub fn height(&self) -> u32 {
        match self {
            Self::Pwg(header) => header.height,
            Self::Apple(header) => header.height,
        }
    }
}

/// PWG Raster's page header (PWG 5102.4 Table 1), field by field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PwgHeader {
    /// `MediaColor`.
    pub media_colour: String,
    /// `MediaType`.
    pub media_type: String,
    /// `PrintContentOptimize`.
    pub content: String,
    /// `CutMedia`.
    pub cut_media: u32,
    /// `Duplex`.
    pub duplex: bool,
    /// `HWResolution`, across and along the feed.
    pub resolution: (u32, u32),
    /// `InsertSheet`.
    pub insert_sheet: bool,
    /// `Jog`.
    pub jog: u32,
    /// `LeadingEdge`.
    pub leading_edge: u32,
    /// `MediaPosition`.
    pub media_position: u32,
    /// `MediaWeightMetric`.
    pub media_weight: u32,
    /// `NumCopies`.
    pub copies: u32,
    /// `Orientation`.
    pub orientation: u32,
    /// `PageSize`, in points.
    pub page_size: (u32, u32),
    /// `Tumble`.
    pub tumble: bool,
    /// `Width`.
    pub width: u32,
    /// `Height`.
    pub height: u32,
    /// `BitsPerColor`.
    pub bits_per_colour: u32,
    /// `BitsPerPixel`.
    pub bits_per_pixel: u32,
    /// `BytesPerLine`.
    pub bytes_per_line: u32,
    /// `ColorSpace`.
    pub colour_space: u32,
    /// `NumColors`.
    pub colours: u32,
    /// `TotalPageCount`.
    pub total_pages: u32,
    /// `CrossFeedTransform`.
    pub cross_feed_transform: i32,
    /// `FeedTransform`.
    pub feed_transform: i32,
    /// `ImageBoxLeft`, `ImageBoxTop`, `ImageBoxRight`, `ImageBoxBottom`.
    pub image_box: (u32, u32, u32, u32),
    /// `AlternatePrimary`.
    pub alternate_primary: u32,
    /// `PrintQuality`.
    pub quality: u32,
    /// `VendorIdentifier`.
    pub vendor: u32,
    /// `VendorLength`.
    pub vendor_length: u32,
    /// `RenderingIntent`.
    pub rendering_intent: String,
    /// `PageSizeName`.
    pub page_size_name: String,
}

/// Apple Raster's page header, as CUPS reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppleHeader {
    /// Bits a pixel.
    pub bits_per_pixel: u8,
    /// The colour space: 0 sGray, 1 sRGB, 2 CIE Lab, 3 Adobe RGB, 4 device
    /// grey, 5 device RGB, 6 device CMYK.
    pub colour_space: u8,
    /// The sides: 1 one, 2 the short edge, 3 the long edge.
    pub duplex: u8,
    /// The print quality.
    pub quality: u8,
    /// The media type's index.
    pub media_type: u8,
    /// The media source's index.
    pub media_position: u8,
    /// The width in pixels.
    pub width: u32,
    /// The height in pixels.
    pub height: u32,
    /// The resolution, the same both ways.
    pub resolution: u32,
}

atomos_error::error! {
    /// Why a stream is no raster this reads.
    #[error("no raster at byte {at}: {reason}")]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Unread {
        /// The offset of the byte it was refused at.
        pub at: usize,
        /// What the byte broke.
        pub reason: &'static str,
    }
}

/// PWG Raster's types (Table 12): colour space, bits a colour, colours.
const PWG_TYPES: [(u32, u32, u32); 13] = [
    (3, 1, 1),   // black_1
    (18, 1, 1),  // sgray_1
    (3, 8, 1),   // black_8
    (18, 8, 1),  // sgray_8
    (1, 8, 3),   // rgb_8
    (19, 8, 3),  // srgb_8
    (20, 8, 3),  // adobe-rgb_8
    (6, 8, 4),   // cmyk_8
    (3, 16, 1),  // black_16
    (18, 16, 1), // sgray_16
    (1, 16, 3),  // rgb_16
    (19, 16, 3), // srgb_16
    (6, 16, 4),  // cmyk_16
];

/// The stream `input`, its pixels at most `limit` bytes in all.
///
/// # Errors
///
/// [`Unread`] at the first byte that is not the format's, or where the
/// pixels would pass `limit`.
pub fn read(input: &[u8], limit: usize) -> Result<Stream, Unread> {
    let mut reader = Reader {
        input,
        at: 0,
        left: limit,
    };
    let synchronisation = reader.take(4, "no synchronisation word")?;
    match synchronisation {
        b"RaS2" => {
            let mut pages = Vec::new();
            while reader.at < input.len() {
                let header = reader.pwg_header()?;
                pages.push(reader.page(Header::Pwg(Box::new(header)), false)?);
            }
            Ok(Stream {
                format: Format::Pwg,
                stated: None,
                pages,
            })
        }
        b"UNIR" => {
            if reader.take(4, "no Apple Raster beginning")? != b"AST\0" {
                return Err(reader.refused(4, "no Apple Raster beginning"));
            }
            let stated = reader.number("no count of pages")?;
            let mut pages = Vec::new();
            while reader.at < input.len() {
                let header = reader.apple_header()?;
                pages.push(reader.page(Header::Apple(header), true)?);
            }
            if pages.len() != as_usize(stated) {
                return Err(reader.refused(0, "a count of pages that is not the stream's"));
            }
            Ok(Stream {
                format: Format::Apple,
                stated: Some(stated),
                pages,
            })
        }
        _ => Err(reader.refused(4, "no synchronisation word of either format")),
    }
}

/// A place in the input.
struct Reader<'a> {
    input: &'a [u8],
    at: usize,
    left: usize,
}

impl<'a> Reader<'a> {
    /// The next `count` bytes.
    fn take(&mut self, count: usize, why: &'static str) -> Result<&'a [u8], Unread> {
        let bytes = self
            .input
            .get(self.at..self.at.saturating_add(count))
            .ok_or(Unread {
                at: self.at,
                reason: why,
            })?;
        self.at += count;
        Ok(bytes)
    }

    /// The next byte.
    fn byte(&mut self, why: &'static str) -> Result<u8, Unread> {
        Ok(self.take(1, why)?[0])
    }

    /// The next 32-bit number, big-endian.
    fn number(&mut self, why: &'static str) -> Result<u32, Unread> {
        let bytes = self.take(4, why)?;
        Ok(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    /// A refusal at `back` bytes before the place.
    fn refused(&self, back: usize, why: &'static str) -> Unread {
        Unread {
            at: self.at - back,
            reason: why,
        }
    }

    /// PWG Raster's page header, held to Table 1.
    fn pwg_header(&mut self) -> Result<PwgHeader, Unread> {
        let start = self.at;
        let fields = Fields {
            header: self.take(1796, "a page header cut short")?,
            start,
        };
        if fields.text(0, "no PwgRaster field")? != "PwgRaster" {
            return Err(fields.refused(0, "no PwgRaster field"));
        }
        let vendor_length = fields.unused()?;
        let duplex = fields.boolean(272, "a Duplex that is no boolean")?;
        let tumble = fields.boolean(368, "a Tumble that is no boolean")?;
        if tumble && !duplex {
            return Err(fields.refused(368, "a Tumble without Duplex"));
        }
        let resolution = (fields.number(276), fields.number(280));
        if resolution.0 == 0 || resolution.1 == 0 {
            return Err(fields.refused(276, "a resolution of 0"));
        }
        let (width, height) = (fields.number(372), fields.number(376));
        if width == 0 || height == 0 {
            return Err(fields.refused(372, "a page of no pixels"));
        }
        let (bits_per_colour, bits_per_pixel, colour_space, colours) = fields.kind()?;
        let bytes_per_line = fields.number(392);
        if u64::from(bytes_per_line) != (u64::from(bits_per_pixel) * u64::from(width)).div_ceil(8) {
            return Err(fields.refused(392, "a BytesPerLine that is not the formula's"));
        }
        let image_box = (
            fields.number(464),
            fields.number(468),
            fields.number(472),
            fields.number(476),
        );
        if image_box != (0, 0, 0, 0)
            && (image_box.0 >= image_box.2
                || image_box.1 >= image_box.3
                || image_box.2 > width
                || image_box.3 > height)
        {
            return Err(fields.refused(464, "an image box outside the page"));
        }
        let quality = fields.number(484);
        if ![0, 3, 4, 5].contains(&quality) {
            return Err(fields.refused(484, "a PrintQuality outside Table 7"));
        }
        Ok(PwgHeader {
            media_colour: fields.text(64, "a MediaColor that is no CString")?,
            media_type: fields.text(128, "a MediaType that is no CString")?,
            content: fields.text(192, "a PrintContentOptimize that is no CString")?,
            cut_media: fields.within(268, 4, "a CutMedia outside Table 8")?,
            duplex,
            resolution,
            insert_sheet: fields.boolean(300, "an InsertSheet that is no boolean")?,
            jog: fields.within(304, 4, "a Jog outside Table 8")?,
            leading_edge: fields.within(308, 1, "a LeadingEdge outside Table 4")?,
            media_position: fields.within(324, 49, "a MediaPosition outside Table 5")?,
            media_weight: fields.number(328),
            copies: fields.number(340),
            orientation: fields.within(344, 3, "an Orientation outside Table 6")?,
            page_size: (fields.number(352), fields.number(356)),
            tumble,
            width,
            height,
            bits_per_colour,
            bits_per_pixel,
            bytes_per_line,
            colour_space,
            colours,
            total_pages: fields.number(452),
            cross_feed_transform: fields.transform(456)?,
            feed_transform: fields.transform(460)?,
            image_box,
            alternate_primary: fields.within(
                480,
                0x00ff_ffff,
                "an AlternatePrimary past 24 bits",
            )?,
            quality,
            vendor: fields.number(508),
            vendor_length,
            rendering_intent: fields.text(1668, "a RenderingIntent that is no CString")?,
            page_size_name: fields.text(1732, "a PageSizeName that is no CString")?,
        })
    }

    /// Apple Raster's page header, held to what CUPS writes and reads.
    fn apple_header(&mut self) -> Result<AppleHeader, Unread> {
        let start = self.at;
        let header = self.take(32, "a page header cut short")?;
        let refused = |at: usize, why: &'static str| Unread {
            at: start + at,
            reason: why,
        };
        let number = |at: usize| {
            u32::from_be_bytes([header[at], header[at + 1], header[at + 2], header[at + 3]])
        };
        let (bits_per_pixel, colour_space) = (header[0], header[1]);
        let colours = match colour_space {
            0 | 4 => 1,
            1..=3 | 5 => 3,
            6 => 4,
            _ => return Err(refused(1, "a colour space CUPS does not read")),
        };
        if bits_per_pixel != 8 * colours && bits_per_pixel != 16 * colours {
            return Err(refused(0, "bits a pixel its colour space has not"));
        }
        if !(1..=3).contains(&header[2]) {
            return Err(refused(2, "sides other than 1, 2 or 3"));
        }
        if ![0, 3, 4, 5].contains(&header[3]) {
            return Err(refused(3, "a quality other than 0, 3, 4 or 5"));
        }
        if header[4] > 13 {
            return Err(refused(4, "a media type past CUPS's list"));
        }
        if header[5] > 49 {
            return Err(refused(5, "a media source past CUPS's list"));
        }
        for at in (6..12).chain(24..32) {
            if header[at] != 0 {
                return Err(refused(at, "a reserved byte that is not 0"));
            }
        }
        let (width, height, resolution) = (number(12), number(16), number(20));
        if width == 0 || height == 0 || resolution == 0 {
            return Err(refused(12, "a page of no pixels or no resolution"));
        }
        Ok(AppleHeader {
            bits_per_pixel,
            colour_space,
            duplex: header[2],
            quality: header[3],
            media_type: header[4],
            media_position: header[5],
            width,
            height,
            resolution,
        })
    }

    /// A page's lines under `header`, the code 128 read where `apple`.
    fn page(&mut self, header: Header, apple: bool) -> Result<Page, Unread> {
        let bytes = header.bytes();
        let pixel = match &header {
            Header::Pwg(pwg) => as_usize(pwg.bits_per_pixel).div_ceil(8),
            Header::Apple(apple) => usize::from(apple.bits_per_pixel / 8),
        };
        let white = match &header {
            Header::Pwg(_) => 0,
            // As CUPS's reader clears the rest of a line: white in the
            // spaces of light (sGray, sRGB, Adobe RGB, device grey and
            // RGB), zero in CIE Lab and of ink.
            Header::Apple(apple) if matches!(apple.colour_space, 2 | 6) => 0,
            Header::Apple(_) => 0xff,
        };
        let height = as_usize(header.height());
        let size = bytes.checked_mul(height).filter(|&size| size <= self.left);
        let Some(size) = size else {
            return Err(self.refused(0, "a page past the limit"));
        };
        self.left -= size;
        let mut pixels = Vec::with_capacity(size);
        let mut line = Vec::with_capacity(bytes);
        while pixels.len() < size {
            let repeats = usize::from(self.byte("a line cut short")?) + 1;
            line.clear();
            while line.len() < bytes {
                match self.byte("a line cut short")? {
                    128 if apple => line.resize(bytes, white),
                    128 => {
                        return Err(
                            self.refused(1, "the code 128, which PWG Raster does not define")
                        );
                    }
                    code @ 0..128 => {
                        let value = self.take(pixel, "a line cut short")?;
                        for _ in 0..=code {
                            line.extend_from_slice(value);
                        }
                    }
                    code => {
                        let count = 257 - usize::from(code);
                        line.extend_from_slice(self.take(count * pixel, "a line cut short")?);
                    }
                }
                if line.len() > bytes {
                    return Err(self.refused(1, "a run past the end of its line"));
                }
            }
            if pixels.len() + repeats * bytes > size {
                return Err(self.refused(0, "lines past the end of their page"));
            }
            for _ in 0..repeats {
                pixels.extend_from_slice(&line);
            }
        }
        Ok(Page { header, pixels })
    }
}

/// A PWG Raster page header's 1796 bytes, at `start` in the stream.
struct Fields<'a> {
    header: &'a [u8],
    start: usize,
}

impl Fields<'_> {
    /// The big-endian number at `at`.
    fn number(&self, at: usize) -> u32 {
        let header = self.header;
        u32::from_be_bytes([header[at], header[at + 1], header[at + 2], header[at + 3]])
    }

    /// A refusal of the field at `at`.
    fn refused(&self, at: usize, why: &'static str) -> Unread {
        Unread {
            at: self.start + at,
            reason: why,
        }
    }

    /// The `CString` of 64 bytes at `at`: printable ASCII, then zeros.
    fn text(&self, at: usize, why: &'static str) -> Result<String, Unread> {
        let bytes = &self.header[at..at + 64];
        let length = bytes
            .iter()
            .position(|&byte| byte == 0)
            .ok_or(self.refused(at, why))?;
        if !bytes[length..].iter().all(|&byte| byte == 0)
            || !bytes[..length]
                .iter()
                .all(|byte| (0x20..=0x7e).contains(byte))
        {
            return Err(self.refused(at, why));
        }
        Ok(String::from_utf8_lossy(&bytes[..length]).into_owned())
    }

    /// The boolean at `at`: 0 or 1.
    fn boolean(&self, at: usize, why: &'static str) -> Result<bool, Unread> {
        match self.number(at) {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(self.refused(at, why)),
        }
    }

    /// The number at `at`, at most `highest`.
    fn within(&self, at: usize, highest: u32, why: &'static str) -> Result<u32, Unread> {
        let value = self.number(at);
        if value <= highest {
            Ok(value)
        } else {
            Err(self.refused(at, why))
        }
    }

    /// The transform at `at`: 1 or -1 (Table 9).
    fn transform(&self, at: usize) -> Result<i32, Unread> {
        match self.number(at).cast_signed() {
            value @ (1 | -1) => Ok(value),
            _ => Err(self.refused(at, "a transform other than 1 or -1")),
        }
    }

    /// The reserved bytes, all 0, and the vendor data within its length,
    /// which this returns.
    fn unused(&self) -> Result<u32, Unread> {
        for (from, to) in [
            (256, 268),
            (284, 300),
            (312, 324),
            (332, 340),
            (348, 352),
            (360, 368),
            (380, 384),
            (404, 420),
            (424, 452),
            (488, 508),
            (1604, 1668),
        ] {
            if let Some(offset) = self.header[from..to].iter().position(|&byte| byte != 0) {
                return Err(self.refused(from + offset, "a reserved byte that is not 0"));
            }
        }
        let vendor_length = self.within(512, 1088, "vendor data longer than its field")?;
        let end = 516 + as_usize(vendor_length);
        if let Some(offset) = self.header[end..1604].iter().position(|&byte| byte != 0) {
            return Err(self.refused(end + offset, "vendor data past its length"));
        }
        Ok(vendor_length)
    }

    /// The type's bits a colour, bits a pixel, colour space and colours:
    /// one of Table 12, its order chunky.
    fn kind(&self) -> Result<(u32, u32, u32, u32), Unread> {
        let (bits_per_colour, bits_per_pixel, colour_space, colours) = (
            self.number(384),
            self.number(388),
            self.number(400),
            self.number(420),
        );
        if !PWG_TYPES.contains(&(colour_space, bits_per_colour, colours))
            || bits_per_pixel != bits_per_colour * colours
        {
            return Err(self.refused(384, "no type of Table 12"));
        }
        if self.number(396) != 0 {
            return Err(self.refused(396, "a ColorOrder other than chunky"));
        }
        Ok((bits_per_colour, bits_per_pixel, colour_space, colours))
    }
}

/// A 32-bit count as an index.
fn as_usize(value: u32) -> usize {
    usize::try_from(value).unwrap_or(usize::MAX)
}

#[cfg(test)]
mod tests {
    //! The reader held to PWG 5102.4's own samples (section 4.4) and to
    //! each refusal it makes, one input each.

    use super::{AppleHeader, Format, Header, PwgHeader, Unread, read};

    /// The most pixels a test lets a stream decode to.
    const LIMIT: usize = 1 << 20;

    /// A PWG page header of a page `width` by `height` of `colour_space`,
    /// `bits_per_colour` and `colours`, every other field its default,
    /// then `fields` set.
    fn pwg_header(
        (width, height): (u32, u32),
        (colour_space, bits_per_colour, colours): (u32, u32, u32),
        fields: &[(usize, u32)],
    ) -> Vec<u8> {
        let mut header = vec![0; 1796];
        header[..9].copy_from_slice(b"PwgRaster");
        let bits = bits_per_colour * colours;
        for (at, value) in [
            (276, 300),
            (280, 300),
            (372, width),
            (376, height),
            (384, bits_per_colour),
            (388, bits),
            (392, (bits * width).div_ceil(8)),
            (400, colour_space),
            (420, colours),
            (456, 1),
            (460, 1),
        ]
        .iter()
        .chain(fields)
        {
            header[*at..*at + 4].copy_from_slice(&value.to_be_bytes());
        }
        header
    }

    /// A stream of PWG Raster of one sGray page, 2 by 1, its header with
    /// `fields` set, and its line.
    fn grey_stream(fields: &[(usize, u32)]) -> Vec<u8> {
        let mut stream = b"RaS2".to_vec();
        stream.extend(pwg_header((2, 1), (18, 8, 1), fields));
        stream.extend([0, 1, 7]);
        stream
    }

    /// What `input` is refused for.
    fn refusal(input: &[u8]) -> &'static str {
        read(input, LIMIT).expect_err("the input is refused").reason
    }

    #[test]
    fn the_standard_s_grey_sample_reads_as_its_figure_says() {
        let mut stream = b"RaS2".to_vec();
        stream.extend(pwg_header((23, 8), (18, 1, 1), &[]));
        stream.extend([
            0x00, 0xFE, 0x8F, 0x78, 0xF7, 0x00, 0xFE, 0x76, 0x77, 0x67, 0x03, 0x02, 0x77, 0x00,
            0xFE, 0x8E, 0x38, 0xE3, 0x00, 0x02, 0xFF,
        ]);
        let decoded = read(&stream, LIMIT).expect("the sample reads");
        assert_eq!(decoded.format, Format::Pwg);
        assert_eq!(
            decoded.pages[0].pixels,
            [
                0x8F, 0x78, 0xF7, 0x76, 0x77, 0x67, 0x77, 0x77, 0x77, 0x77, 0x77, 0x77, 0x77, 0x77,
                0x77, 0x77, 0x77, 0x77, 0x8E, 0x38, 0xE3, 0xFF, 0xFF, 0xFF
            ]
        );
    }

    #[test]
    fn the_standard_s_colour_sample_reads_as_its_figure_says() {
        let (white, yellow, blue, green, red) = (
            [0xFF, 0xFF, 0xFF],
            [0xFF, 0xFF, 0x00],
            [0x00, 0x00, 0xFF],
            [0x00, 0xFF, 0x00],
            [0xFF, 0x00, 0x00],
        );
        let mut stream = b"RaS2".to_vec();
        stream.extend(pwg_header((8, 8), (19, 8, 3), &[]));
        stream.extend([
            0x00, 0x00, 0xFF, 0xFF, 0xFF, 0x02, 0xFF, 0xFF, 0x00, 0x03, 0xFF, 0xFF, 0xFF,
        ]);
        stream.extend([
            0x00, 0xFE, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0x00,
        ]);
        stream.extend([
            0x02, 0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0xFF, 0x00, 0xFF, 0xFF, 0xFF,
        ]);
        stream.extend([
            0x00, 0x01, 0xFF, 0xFF, 0x00, 0x02, 0xFF, 0xFF, 0xFF, 0x02, 0x00, 0xFF, 0x00,
        ]);
        stream.extend([0x00, 0x02, 0xFF, 0xFF, 0x00, 0x02, 0xFF, 0xFF, 0xFF]);
        stream.extend([0xFF, 0x00, 0xFF, 0x00, 0xFF, 0xFF, 0xFF]);
        stream.extend([
            0x00, 0x00, 0xFF, 0xFF, 0xFF, 0x02, 0xFF, 0xFF, 0x00, 0x03, 0xFF, 0xFF, 0xFF,
        ]);
        stream.extend([0x00, 0x07, 0xFF, 0xFF, 0xFF, 0x01, 0x07, 0xFF, 0x00, 0x00]);
        let lines: [[[u8; 3]; 8]; 8] = [
            [white, yellow, yellow, yellow, white, white, white, white],
            [yellow, blue, yellow, white, white, white, green, white],
            [yellow, yellow, white, white, white, green, green, green],
            [yellow, yellow, yellow, white, white, white, green, white],
            [white, yellow, yellow, yellow, white, white, white, white],
            [white; 8],
            [red; 8],
            [red; 8],
        ];
        let decoded = read(&stream, LIMIT).expect("the sample reads");
        assert_eq!(decoded.pages[0].pixels, lines.as_flattened().as_flattened());
    }

    #[test]
    fn every_field_of_a_pwg_header_is_read_where_table_1_puts_it() {
        let mut stream = b"RaS2".to_vec();
        let mut header = pwg_header(
            (2, 1),
            (6, 8, 4),
            &[
                (268, 1),
                (272, 1),
                (300, 1),
                (304, 2),
                (308, 1),
                (324, 20),
                (328, 80),
                (340, 3),
                (344, 1),
                (352, 595),
                (356, 842),
                (368, 1),
                (452, 9),
                (456, u32::MAX),
                (460, u32::MAX),
                (464, 0),
                (468, 0),
                (472, 2),
                (476, 1),
                (480, 0x0012_3456),
                (484, 5),
                (508, 0x04e8),
                (512, 2),
            ],
        );
        for (at, text) in [
            (64, "white"),
            (128, "stationery"),
            (192, "text"),
            (1668, "perceptual"),
            (1732, "iso_a4_210x297mm"),
        ] {
            header[at..at + text.len()].copy_from_slice(text.as_bytes());
        }
        header[516..518].copy_from_slice(&[1, 2]);
        stream.extend(header);
        stream.extend([0, 1, 1, 2, 3, 4]);
        let decoded = read(&stream, LIMIT).expect("the stream reads");
        let expected = PwgHeader {
            media_colour: "white".to_owned(),
            media_type: "stationery".to_owned(),
            content: "text".to_owned(),
            cut_media: 1,
            duplex: true,
            resolution: (300, 300),
            insert_sheet: true,
            jog: 2,
            leading_edge: 1,
            media_position: 20,
            media_weight: 80,
            copies: 3,
            orientation: 1,
            page_size: (595, 842),
            tumble: true,
            width: 2,
            height: 1,
            bits_per_colour: 8,
            bits_per_pixel: 32,
            bytes_per_line: 8,
            colour_space: 6,
            colours: 4,
            total_pages: 9,
            cross_feed_transform: -1,
            feed_transform: -1,
            image_box: (0, 0, 2, 1),
            alternate_primary: 0x0012_3456,
            quality: 5,
            vendor: 0x04e8,
            vendor_length: 2,
            rendering_intent: "perceptual".to_owned(),
            page_size_name: "iso_a4_210x297mm".to_owned(),
        };
        assert_eq!(decoded.pages[0].header, Header::Pwg(Box::new(expected)));
        assert_eq!(
            (
                decoded.pages[0].header.bytes(),
                decoded.pages[0].header.height()
            ),
            (8, 1)
        );
        assert_eq!(decoded.pages[0].pixels, [1, 2, 3, 4, 1, 2, 3, 4]);
    }

    #[test]
    fn a_pwg_header_off_its_table_is_refused_for_what_it_breaks() {
        for (fields, reason) in [
            (vec![(256, 1)], "a reserved byte that is not 0"),
            (vec![(1604, 1)], "a reserved byte that is not 0"),
            (vec![(512, 1089)], "vendor data longer than its field"),
            (vec![(512, 0), (516, 1)], "vendor data past its length"),
            (vec![(272, 2)], "a Duplex that is no boolean"),
            (vec![(368, 2)], "a Tumble that is no boolean"),
            (vec![(368, 1)], "a Tumble without Duplex"),
            (vec![(276, 0)], "a resolution of 0"),
            (vec![(280, 0)], "a resolution of 0"),
            (vec![(372, 0)], "a page of no pixels"),
            (vec![(376, 0)], "a page of no pixels"),
            (vec![(400, 19)], "no type of Table 12"),
            (vec![(388, 16)], "no type of Table 12"),
            (vec![(392, 3)], "a BytesPerLine that is not the formula's"),
            (vec![(396, 1)], "a ColorOrder other than chunky"),
            (vec![(456, 0)], "a transform other than 1 or -1"),
            (vec![(460, 2)], "a transform other than 1 or -1"),
            (vec![(472, 3), (476, 1)], "an image box outside the page"),
            (
                vec![(468, 1), (472, 1), (476, 1)],
                "an image box outside the page",
            ),
            (
                vec![(464, 1), (472, 1), (476, 1)],
                "an image box outside the page",
            ),
            (vec![(472, 1), (476, 2)], "an image box outside the page"),
            (vec![(484, 2)], "a PrintQuality outside Table 7"),
            (vec![(268, 5)], "a CutMedia outside Table 8"),
            (vec![(300, 2)], "an InsertSheet that is no boolean"),
            (vec![(304, 5)], "a Jog outside Table 8"),
            (vec![(308, 2)], "a LeadingEdge outside Table 4"),
            (vec![(324, 50)], "a MediaPosition outside Table 5"),
            (vec![(344, 4)], "an Orientation outside Table 6"),
            (vec![(480, 0x0100_0000)], "an AlternatePrimary past 24 bits"),
        ] {
            assert_eq!(refusal(&grey_stream(&fields)), reason, "{fields:?}");
        }
    }

    #[test]
    fn a_text_of_a_pwg_header_that_is_no_cstring_is_refused() {
        for (at, reason) in [
            (0, "no PwgRaster field"),
            (64, "a MediaColor that is no CString"),
            (128, "a MediaType that is no CString"),
            (192, "a PrintContentOptimize that is no CString"),
            (1668, "a RenderingIntent that is no CString"),
            (1732, "a PageSizeName that is no CString"),
        ] {
            for (bytes, why) in [
                (&[0x41; 64][..], "with no NUL"),
                (&[0x41, 0x00, 0x41][..], "with a byte past its NUL"),
                (&[0x7f][..], "with a control character"),
            ] {
                let mut stream = grey_stream(&[]);
                stream[4 + at..4 + at + bytes.len()].copy_from_slice(bytes);
                assert_eq!(refusal(&stream), reason, "{at} {why}");
            }
        }
        let mut stream = grey_stream(&[]);
        stream[4..13].copy_from_slice(b"CupsRastr");
        assert_eq!(refusal(&stream), "no PwgRaster field");
    }

    #[test]
    fn lines_off_the_compression_are_refused_for_what_they_break() {
        let header = grey_stream(&[]);
        let header = &header[..header.len() - 3];
        for (lines, reason) in [
            (&[][..], "a page header cut short"),
            (&[0][..], "a line cut short"),
            (&[0, 0][..], "a line cut short"),
            (&[0, 0xff, 1][..], "a line cut short"),
            (
                &[0, 0x80][..],
                "the code 128, which PWG Raster does not define",
            ),
            (&[0, 2, 9][..], "a run past the end of its line"),
            (&[0, 0xfe, 1, 2, 3][..], "a run past the end of its line"),
            (&[1, 1, 9][..], "lines past the end of their page"),
        ] {
            let mut stream = header.to_vec();
            if lines.is_empty() {
                stream.truncate(stream.len() - 1);
            }
            stream.extend(lines);
            assert_eq!(refusal(&stream), reason, "{lines:?}");
        }
        assert_eq!(refusal(&grey_stream(&[])[..3]), "no synchronisation word");
        assert_eq!(refusal(b"RaS3"), "no synchronisation word of either format");
    }

    #[test]
    fn a_page_past_the_limit_is_refused_before_it_is_decoded() {
        let refused = read(&grey_stream(&[]), 1).expect_err("past the limit");
        assert_eq!(
            refused,
            Unread {
                at: 1800,
                reason: "a page past the limit"
            }
        );
        assert_eq!(
            refused.to_string(),
            "no raster at byte 1800: a page past the limit"
        );
    }

    /// An Apple Raster stream of `pages` stated pages, one page of it 2 by
    /// 1 with `header` its header's first six bytes, `fields` written over
    /// it, and `lines` its lines.
    fn apple_stream(pages: u32, header: [u8; 6], fields: &[(usize, u8)], lines: &[u8]) -> Vec<u8> {
        let mut stream = b"UNIRAST\0".to_vec();
        stream.extend(pages.to_be_bytes());
        let mut page = [0; 32];
        page[..6].copy_from_slice(&header);
        page[12..16].copy_from_slice(&2_u32.to_be_bytes());
        page[16..20].copy_from_slice(&1_u32.to_be_bytes());
        page[20..24].copy_from_slice(&600_u32.to_be_bytes());
        for &(at, value) in fields {
            page[at] = value;
        }
        stream.extend(page);
        stream.extend(lines);
        stream
    }

    #[test]
    fn an_apple_page_reads_as_cups_writes_it_and_the_code_128_whitens_the_rest_of_its_line() {
        let decoded = read(
            &apple_stream(1, [24, 1, 3, 4, 2, 1], &[], &[0, 0, 1, 2, 3, 128]),
            LIMIT,
        )
        .expect("the stream reads");
        assert_eq!((decoded.format, decoded.stated), (Format::Apple, Some(1)));
        assert_eq!(
            decoded.pages[0].header,
            Header::Apple(AppleHeader {
                bits_per_pixel: 24,
                colour_space: 1,
                duplex: 3,
                quality: 4,
                media_type: 2,
                media_position: 1,
                width: 2,
                height: 1,
                resolution: 600,
            })
        );
        assert_eq!(
            (
                decoded.pages[0].header.bytes(),
                decoded.pages[0].header.height()
            ),
            (6, 1)
        );
        assert_eq!(decoded.pages[0].pixels, [1, 2, 3, 255, 255, 255]);
        let cmyk = read(&apple_stream(1, [32, 6, 1, 0, 0, 0], &[], &[0, 128]), LIMIT)
            .expect("the stream reads");
        assert_eq!(cmyk.pages[0].pixels, [0; 8]);
        let lab = read(&apple_stream(1, [24, 2, 1, 0, 0, 0], &[], &[0, 128]), LIMIT)
            .expect("the stream reads");
        assert_eq!(lab.pages[0].pixels, [0; 6]);
        let adobe = read(&apple_stream(1, [24, 3, 1, 0, 0, 0], &[], &[0, 128]), LIMIT)
            .expect("the stream reads");
        assert_eq!(adobe.pages[0].pixels, [0xff; 6]);
    }

    #[test]
    fn an_apple_stream_off_what_cups_writes_is_refused_for_what_it_breaks() {
        let line = [0, 1, 9];
        for (stream, reason) in [
            (
                apple_stream(1, [8, 7, 1, 4, 0, 0], &[], &line),
                "a colour space CUPS does not read",
            ),
            (
                apple_stream(1, [24, 0, 1, 4, 0, 0], &[], &line),
                "bits a pixel its colour space has not",
            ),
            (
                apple_stream(1, [8, 0, 0, 4, 0, 0], &[], &line),
                "sides other than 1, 2 or 3",
            ),
            (
                apple_stream(1, [8, 0, 4, 4, 0, 0], &[], &line),
                "sides other than 1, 2 or 3",
            ),
            (
                apple_stream(1, [8, 0, 1, 1, 0, 0], &[], &line),
                "a quality other than 0, 3, 4 or 5",
            ),
            (
                apple_stream(1, [8, 0, 1, 4, 14, 0], &[], &line),
                "a media type past CUPS's list",
            ),
            (
                apple_stream(1, [8, 0, 1, 4, 0, 50], &[], &line),
                "a media source past CUPS's list",
            ),
            (
                apple_stream(1, [8, 0, 1, 4, 0, 0], &[(6, 1)], &line),
                "a reserved byte that is not 0",
            ),
            (
                apple_stream(1, [8, 0, 1, 4, 0, 0], &[(31, 1)], &line),
                "a reserved byte that is not 0",
            ),
            (
                apple_stream(1, [8, 0, 1, 4, 0, 0], &[(15, 0)], &line),
                "a page of no pixels or no resolution",
            ),
            (
                apple_stream(1, [8, 0, 1, 4, 0, 0], &[(19, 0)], &line),
                "a page of no pixels or no resolution",
            ),
            (
                apple_stream(1, [8, 0, 1, 4, 0, 0], &[(22, 0), (23, 0)], &line),
                "a page of no pixels or no resolution",
            ),
            (
                apple_stream(2, [8, 0, 1, 4, 0, 0], &[], &line),
                "a count of pages that is not the stream's",
            ),
            (
                apple_stream(1, [8, 0, 1, 4, 0, 0], &[], &line)[..40].to_vec(),
                "a page header cut short",
            ),
            (b"UNIRAST".to_vec(), "no Apple Raster beginning"),
            (b"UNIRASTX".to_vec(), "no Apple Raster beginning"),
            (b"UNIRAST\0\0".to_vec(), "no count of pages"),
        ] {
            assert_eq!(refusal(&stream), reason);
        }
        let decoded = read(
            &apple_stream(1, [16, 4, 2, 5, 0, 49], &[], &[0, 0, 1, 2, 0, 3, 4]),
            LIMIT,
        )
        .expect("16 bits of device grey read");
        assert_eq!(decoded.pages[0].pixels, [1, 2, 3, 4]);
    }
}
