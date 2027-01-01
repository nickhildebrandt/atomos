// SPDX-License-Identifier: Apache-2.0

//! A page as the print service describes it to the writer: its sheet, its
//! resolution, its encoding and what PWG 5102.4's page header says beside
//! them (Table 1) -- and the bitmap it makes, its size in pixels derived
//! from the sheet at the resolution, or the reason it is refused.

/// The highest resolution a page is written at, in pixels per inch in
/// either direction: twice the finest a printer is known to state (an
/// inkjet's 5760 dots per inch across), so that no product of the page's
/// arithmetic leaves 64 bits and no printer's own is refused.
pub const RESOLUTION_LIMIT: u32 = 9600;

/// The longest side a sheet may have, in hundredths of a millimetre (five
/// metres): past every standardized size of PWG 5101.1, and the bound that
/// keeps a line of the widest page at the highest resolution within 32 bits
/// (cups-filters' CVE-2025-64503 overflowed `bytesPerLine` from a large
/// page).
pub const MEDIA_LIMIT: u32 = 500_000;

/// A printer's raster format.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Format {
    /// Apple Raster ("URF"), that of Apple's `AirPrint`, as CUPS writes it.
    Apple,
    /// PWG Raster (PWG 5102.4), IPP Everywhere's.
    Pwg,
}

impl Format {
    /// Its MIME media type, as `document-format-supported` names it.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Apple => "image/urf",
            Self::Pwg => "image/pwg-raster",
        }
    }
}

/// How each 8-bit sample of a band in grey, sRGB or device CMYK reaches
/// the page.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Tone {
    /// As it is.
    Continuous,
    /// At one of the two ends: a sample of 128 or more as 255, a lesser as
    /// 0 -- IPP's `bi-level` on a printer that takes no `black_1`. Of a
    /// grey drawn in sRGB or as black alone in CMYK, it is the threshold
    /// [`Halftone::Threshold`] applies.
    Thresholded,
}

/// How a band in grey becomes one bit of black a pixel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Halftone {
    /// By the crate's one ordered dither ([`crate::inked`]): IPP's
    /// `monochrome`, its shades as the share of pixels inked.
    Dither,
    /// By the threshold at half: a grey below 128 inked, IPP's `bi-level`.
    Threshold,
}

/// What a page's pixels are as the stream carries them, from a band of
/// 8-bit samples in the space [`Encoding::space`] names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Encoding {
    /// sGray at 8 bits: PWG's `sgray_8`, Apple's `W8`.
    Grey(Tone),
    /// sRGB at 8 bits a component: PWG's `srgb_8`, Apple's `SRGB24`.
    Rgb(Tone),
    /// Device CMYK at 8 bits a colorant: PWG's `cmyk_8`, Apple's
    /// `DEVCMYK32`.
    Cmyk(Tone),
    /// One bit of black a pixel, from a band in grey: PWG's `black_1`;
    /// Apple Raster has none.
    Black(Halftone),
}

impl Encoding {
    /// The space of the bands the drawer hands for it.
    #[must_use]
    pub fn space(self) -> Space {
        match self {
            Self::Grey(_) | Self::Black(_) => Space::Grey,
            Self::Rgb(_) => Space::Rgb,
            Self::Cmyk(_) => Space::Cmyk,
        }
    }

    /// The keyword the printer states it by in `format`: PWG's
    /// `pwg-raster-document-type-supported`, or the `urf-supported` type
    /// at 8 bits; none for black in Apple Raster.
    #[must_use]
    pub fn word(self, format: Format) -> Option<&'static str> {
        match (format, self) {
            (Format::Apple, Self::Grey(_)) => Some("W8"),
            (Format::Apple, Self::Rgb(_)) => Some("SRGB24"),
            (Format::Apple, Self::Cmyk(_)) => Some("DEVCMYK32"),
            (Format::Apple, Self::Black(_)) => None,
            (Format::Pwg, Self::Grey(_)) => Some("sgray_8"),
            (Format::Pwg, Self::Rgb(_)) => Some("srgb_8"),
            (Format::Pwg, Self::Cmyk(_)) => Some("cmyk_8"),
            (Format::Pwg, Self::Black(_)) => Some("black_1"),
        }
    }

    /// Bits a pixel of the stream takes.
    #[must_use]
    pub fn bits(self) -> u32 {
        match self {
            Self::Grey(_) => 8,
            Self::Rgb(_) => 24,
            Self::Cmyk(_) => 32,
            Self::Black(_) => 1,
        }
    }
}

/// The space of a band: what its 8-bit samples mean, a pixel's samples
/// side by side.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Space {
    /// sGray: one sample, 0 black, 255 white.
    Grey,
    /// sRGB: red, green and blue.
    Rgb,
    /// Device CMYK: cyan, magenta, yellow and black, 0 no ink, 255 full.
    Cmyk,
}

impl Space {
    /// Samples a pixel has.
    #[must_use]
    pub fn samples(self) -> usize {
        match self {
            Self::Grey => 1,
            Self::Rgb => 3,
            Self::Cmyk => 4,
        }
    }
}

/// A sheet's sides, IPP's `sides`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Sides {
    /// `one-sided`.
    One,
    /// `two-sided-long-edge`: turned over the long edge, as a book.
    TwoLongEdge,
    /// `two-sided-short-edge`: turned over the short edge, as a pad.
    TwoShortEdge,
}

/// How a duplex printer lays the back of a sheet, which it states as
/// `pwg-raster-document-sheet-back` or by `urf-supported`'s `DM1` to `DM4`
/// (PWG 5102.4 section 5.1.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SheetBack {
    /// `normal`, Apple's `DM1`: the back as the front.
    Normal,
    /// `flipped`, `DM2`: the back mirrored across the edge it turns over.
    Flipped,
    /// `rotated`, `DM3`: the back of a long-edge sheet turned half round.
    Rotated,
    /// `manual-tumble`, `DM4`: the back of a short-edge sheet turned half
    /// round.
    ManualTumble,
}

impl SheetBack {
    /// The keyword of `pwg-raster-document-sheet-back`, or none.
    #[must_use]
    pub fn of_pwg(word: &str) -> Option<Self> {
        match word {
            "normal" => Some(Self::Normal),
            "flipped" => Some(Self::Flipped),
            "rotated" => Some(Self::Rotated),
            "manual-tumble" => Some(Self::ManualTumble),
            _ => None,
        }
    }

    /// The `DM<n>` keyword among `urf-supported`'s values, as PAPPL writes
    /// it and CUPS reads it (`ppd-cache.c`): `DM1` normal, `DM2` flipped,
    /// `DM3` rotated, `DM4` manual tumble; none where no value is one.
    #[must_use]
    pub fn of_apple(words: &[String]) -> Option<Self> {
        words.iter().find_map(|word| match word.as_str() {
            "DM1" => Some(Self::Normal),
            "DM2" => Some(Self::Flipped),
            "DM3" => Some(Self::Rotated),
            "DM4" => Some(Self::ManualTumble),
            _ => None,
        })
    }

    /// PWG Raster's `CrossFeedTransform` and `FeedTransform` of a back side
    /// of a sheet printed on `sides` (Table 9).
    #[must_use]
    pub fn transform(self, sides: Sides) -> (i32, i32) {
        match (sides, self) {
            (Sides::TwoLongEdge, Self::Flipped) => (1, -1),
            (Sides::TwoLongEdge, Self::Rotated) | (Sides::TwoShortEdge, Self::ManualTumble) => {
                (-1, -1)
            }
            (Sides::TwoShortEdge, Self::Flipped) => (-1, 1),
            (Sides::One, _)
            | (Sides::TwoLongEdge, Self::Normal | Self::ManualTumble)
            | (Sides::TwoShortEdge, Self::Normal | Self::Rotated) => (1, 1),
        }
    }
}

/// Which side of its sheet a page is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Side {
    /// The front, always in the printer's own orientation.
    Front,
    /// The back, laid as the printer states.
    Back(SheetBack),
}

/// The orientation a page is said to have, IPP's `orientation-requested`
/// (`OrientationEnum`, Table 6); the bitmap itself is always in the
/// printer's own coordinates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Orientation {
    /// Not turned.
    Portrait,
    /// Turned a quarter anticlockwise.
    Landscape,
    /// Turned half round.
    ReversePortrait,
    /// Turned a quarter clockwise.
    ReverseLandscape,
}

impl Orientation {
    /// Its number in the page header.
    pub(crate) fn number(self) -> u32 {
        match self {
            Self::Portrait => 0,
            Self::Landscape => 1,
            Self::ReversePortrait => 2,
            Self::ReverseLandscape => 3,
        }
    }
}

/// The print quality, IPP's `print-quality` (`PrintQualityEnum`, Table 7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Quality {
    /// The printer's default.
    Default,
    /// `draft`.
    Draft,
    /// `normal`.
    Normal,
    /// `high`.
    High,
}

impl Quality {
    /// Its number in both formats' page headers.
    pub(crate) fn number(self) -> u8 {
        match self {
            Self::Default => 0,
            Self::Draft => 3,
            Self::Normal => 4,
            Self::High => 5,
        }
    }
}

/// Which edge of the sheet the printer feeds first (`EdgeEnum`, Table 4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Edge {
    /// `ShortEdgeFirst`.
    Short,
    /// `LongEdgeFirst`.
    Long,
}

impl Edge {
    /// Its number in the page header.
    pub(crate) fn number(self) -> u32 {
        match self {
            Self::Short => 0,
            Self::Long => 1,
        }
    }
}

/// When a finishing step is done (`WhenEnum`, Table 8).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum When {
    /// Never.
    Never,
    /// After the document.
    AfterDocument,
    /// After the job.
    AfterJob,
    /// After each set, a copy.
    AfterSet,
    /// After each page.
    AfterPage,
}

impl When {
    /// Its number in the page header.
    pub(crate) fn number(self) -> u32 {
        match self {
            Self::Never => 0,
            Self::AfterDocument => 1,
            Self::AfterJob => 2,
            Self::AfterSet => 3,
            Self::AfterPage => 4,
        }
    }
}

/// The media sources in the order of `MediaPositionEnum` (Table 5), each by
/// the keyword IPP's `media-source` names it with -- the order CUPS's
/// `cupsRasterInitHeader` and PAPPL's `IS` indices take too.
const SOURCES: [&str; 50] = [
    "auto",
    "main",
    "alternate",
    "large-capacity",
    "manual",
    "envelope",
    "disc",
    "photo",
    "hagaki",
    "main-roll",
    "alternate-roll",
    "top",
    "middle",
    "bottom",
    "side",
    "left",
    "right",
    "center",
    "rear",
    "by-pass-tray",
    "tray-1",
    "tray-2",
    "tray-3",
    "tray-4",
    "tray-5",
    "tray-6",
    "tray-7",
    "tray-8",
    "tray-9",
    "tray-10",
    "tray-11",
    "tray-12",
    "tray-13",
    "tray-14",
    "tray-15",
    "tray-16",
    "tray-17",
    "tray-18",
    "tray-19",
    "tray-20",
    "roll-1",
    "roll-2",
    "roll-3",
    "roll-4",
    "roll-5",
    "roll-6",
    "roll-7",
    "roll-8",
    "roll-9",
    "roll-10",
];

/// Where a sheet is taken from, `MediaPositionEnum` (Table 5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Source(u8);

impl Source {
    /// The printer's default or its own choice, `auto`.
    pub const AUTO: Self = Self(0);

    /// The source IPP's `media-source` keyword `word` names, or none where
    /// the page header has no number for it.
    #[must_use]
    pub fn of(word: &str) -> Option<Self> {
        SOURCES
            .iter()
            .position(|source| *source == word)
            .and_then(|position| u8::try_from(position).ok())
            .map(Self)
    }

    /// Its keyword.
    #[must_use]
    pub fn word(self) -> &'static str {
        SOURCES[usize::from(self.0)]
    }

    /// Its number in both formats' page headers.
    pub(crate) fn number(self) -> u8 {
        self.0
    }
}

/// A sheet as IPP's `media-col` describes it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Media {
    /// Its width, across the feed, in hundredths of a millimetre.
    pub width: u32,
    /// Its length, along the feed, in hundredths of a millimetre.
    pub length: u32,
    /// Its self-describing name (PWG 5101.1, `iso_a4_210x297mm`), or empty
    /// for the printer's default: `PageSizeName`.
    pub name: String,
    /// Its type, `media-type` (`stationery`), or empty for the default:
    /// `MediaType`.
    pub kind: String,
    /// Its colour, `media-color`, or empty for the default: `MediaColor`.
    pub colour: String,
    /// Where it is taken from: `MediaPosition`.
    pub source: Source,
    /// Its weight in grams a square metre, or 0 for the default:
    /// `MediaWeightMetric`.
    pub weight: u32,
}

/// A page's resolution, in pixels per inch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Resolution {
    /// Across the feed.
    pub cross_feed: u32,
    /// Along the feed.
    pub feed: u32,
}

/// The part of a bitmap that holds content (`ImageBox`, section 4.3.2.9),
/// by the edges of its pixels: from `left` and `top` up to, not including,
/// `right` and `bottom`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ImageBox {
    /// The first column.
    pub left: u32,
    /// The first line.
    pub top: u32,
    /// The column past the last.
    pub right: u32,
    /// The line past the last.
    pub bottom: u32,
}

/// A page to be written.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Page {
    /// Its sheet.
    pub media: Media,
    /// Its resolution.
    pub resolution: Resolution,
    /// What its pixels are.
    pub encoding: Encoding,
    /// The job's sides: `Duplex` and `Tumble`.
    pub sides: Sides,
    /// Which side of the sheet it is.
    pub side: Side,
    /// The orientation it is said to have: `Orientation`.
    pub orientation: Orientation,
    /// The print quality: `PrintQuality`.
    pub quality: Quality,
    /// The edge the printer feeds first: `LeadingEdge`.
    pub leading_edge: Edge,
    /// The copies of it the printer makes, or 0 for its default:
    /// `NumCopies`.
    pub copies: u32,
    /// Where its content lies, where known: `ImageBox`.
    pub image_box: Option<ImageBox>,
    /// What its content is, `print-content-optimize`, or empty:
    /// `PrintContentOptimize`.
    pub content: String,
    /// `print-rendering-intent`, or empty: `RenderingIntent`.
    pub rendering_intent: String,
    /// When the printer cuts: `CutMedia`.
    pub cut: When,
    /// When the printer jogs: `Jog`.
    pub jog: When,
    /// Whether a blank sheet goes before it: `InsertSheet`.
    pub insert_sheet: bool,
}

impl Page {
    /// A page on `media` at `resolution` in `encoding`, its front on one
    /// side, every other field the printer's default.
    #[must_use]
    pub fn new(media: Media, resolution: Resolution, encoding: Encoding) -> Self {
        Self {
            media,
            resolution,
            encoding,
            sides: Sides::One,
            side: Side::Front,
            orientation: Orientation::Portrait,
            quality: Quality::Default,
            leading_edge: Edge::Short,
            copies: 0,
            image_box: None,
            content: String::new(),
            rendering_intent: String::new(),
            cut: When::Never,
            jog: When::Never,
            insert_sheet: false,
        }
    }

    /// The bitmap it makes in `format`, or why it is refused.
    ///
    /// # Errors
    ///
    /// [`Refused`], naming the first of its fields that cannot be written.
    pub fn bitmap(&self, format: Format) -> Result<Bitmap, Refused> {
        let Resolution { cross_feed, feed } = self.resolution;
        if !(1..=RESOLUTION_LIMIT).contains(&cross_feed) || !(1..=RESOLUTION_LIMIT).contains(&feed)
        {
            return Err(Refused::Resolution { cross_feed, feed });
        }
        let (width, length) = (self.media.width, self.media.length);
        if !(1..=MEDIA_LIMIT).contains(&width) || !(1..=MEDIA_LIMIT).contains(&length) {
            return Err(Refused::Media { width, length });
        }
        let columns = pixels(width, cross_feed);
        let lines = pixels(length, feed);
        if columns == 0 || lines == 0 {
            return Err(Refused::Empty { columns, lines });
        }
        for (field, text) in [
            ("its size's name", &self.media.name),
            ("its media's type", &self.media.kind),
            ("its media's colour", &self.media.colour),
            ("its content", &self.content),
            ("its rendering intent", &self.rendering_intent),
        ] {
            if text.len() > 63 || !text.bytes().all(|byte| (0x20..=0x7e).contains(&byte)) {
                return Err(Refused::Text { field });
            }
        }
        if let Some(image_box) = self.image_box
            && (image_box.left >= image_box.right
                || image_box.top >= image_box.bottom
                || image_box.right > columns
                || image_box.bottom > lines)
        {
            return Err(Refused::ImageBox {
                image_box,
                columns,
                lines,
            });
        }
        let transform = match self.side {
            Side::Front => (1, 1),
            Side::Back(_) if self.sides == Sides::One => return Err(Refused::BackOfOneSided),
            Side::Back(sheet_back) => sheet_back.transform(self.sides),
        };
        if format == Format::Apple {
            if cross_feed != feed {
                return Err(Refused::Unsquare { cross_feed, feed });
            }
            if let Encoding::Black(_) = self.encoding {
                return Err(Refused::AppleBlack);
            }
        }
        let bits = self.encoding.bits();
        Ok(Bitmap {
            columns,
            lines,
            bytes: narrowed((u64::from(columns) * u64::from(bits)).div_ceil(8)),
            transform,
        })
    }

    /// `PageSize`: the sheet in points, truncated as CUPS's
    /// `cupsRasterInitHeader` truncates it.
    pub(crate) fn points(&self) -> (u32, u32) {
        (points(self.media.width), points(self.media.length))
    }
}

/// The pixels `hundredths` of a millimetre take at `resolution` pixels per
/// inch, truncated as CUPS's `cupsRasterInitHeader` truncates them: the
/// bitmap never wider than its sheet.
fn pixels(hundredths: u32, resolution: u32) -> u32 {
    narrowed(u64::from(hundredths) * u64::from(resolution) / 2540)
}

/// `hundredths` of a millimetre in points, truncated.
fn points(hundredths: u32) -> u32 {
    narrowed(u64::from(hundredths) * 72 / 2540)
}

/// `value` in 32 bits, at most `u32::MAX`. Every value the page's
/// arithmetic narrows stays far below it once its fields are within
/// [`MEDIA_LIMIT`] and [`RESOLUTION_LIMIT`] -- a page is at most
/// 500,000 * 9,600 / 2,540 = 1,889,763 pixels a side, a line at most four
/// bytes a pixel -- and its fields are checked before their bitmap is
/// derived; the bound is the arithmetic's own, for any input.
fn narrowed(value: u64) -> u32 {
    u32::try_from(value).unwrap_or(u32::MAX)
}

/// The bitmap a page makes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Bitmap {
    /// Its width in pixels: `Width`.
    pub columns: u32,
    /// Its height in pixels: `Height`.
    pub lines: u32,
    /// The bytes of one line of the stream, uncompressed: `BytesPerLine`.
    pub bytes: u32,
    /// `CrossFeedTransform` and `FeedTransform`.
    pub transform: (i32, i32),
}

atomos_error::error! {
    /// Why a page cannot be written.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Refused {
        /// A resolution of none, or past [`RESOLUTION_LIMIT`].
        #[error(
            "the page's resolution {cross_feed}x{feed} is not between 1 and {RESOLUTION_LIMIT} pixels \
             per inch"
        )]
        Resolution {
            /// Across the feed.
            cross_feed: u32,
            /// Along the feed.
            feed: u32,
        },
        /// A sheet of no size, or past [`MEDIA_LIMIT`].
        #[error(
            "the page's sheet of {width} by {length} hundredths of a millimetre is not between 1 and \
             {MEDIA_LIMIT} each way"
        )]
        Media {
            /// Its width.
            width: u32,
            /// Its length.
            length: u32,
        },
        /// A sheet so small at its resolution that it has no pixel.
        #[error("the page's bitmap of {columns} by {lines} pixels holds no pixel")]
        Empty {
            /// Its width in pixels.
            columns: u32,
            /// Its height in pixels.
            lines: u32,
        },
        /// A text of the page header longer than 63 bytes, or holding
        /// anything but printable ASCII.
        #[error("the page's text of {field} is not up to 63 printable ASCII characters")]
        Text {
            /// Which.
            field: &'static str,
        },
        /// A box of content that holds nothing or is not inside the bitmap.
        #[error(
            "the page's image box from {}, {} to {}, {} is not inside its bitmap of {columns} by \
             {lines} pixels",
            image_box.left,
            image_box.top,
            image_box.right,
            image_box.bottom
        )]
        ImageBox {
            /// The box.
            image_box: ImageBox,
            /// The bitmap's width.
            columns: u32,
            /// The bitmap's height.
            lines: u32,
        },
        /// A back side of a sheet printed on one side.
        #[error("the page is the back of a sheet printed on one side")]
        BackOfOneSided,
        /// Apple Raster, which states one resolution, for one that is not
        /// square.
        #[error("Apple Raster has one resolution, and the page's is {cross_feed}x{feed}")]
        Unsquare {
            /// Across the feed.
            cross_feed: u32,
            /// Along the feed.
            feed: u32,
        },
        /// Apple Raster, which has no one-bit black.
        #[error("Apple Raster has no one-bit black")]
        AppleBlack,
    }
}
