// SPDX-License-Identifier: GPL-3.0-or-later

//! The protocol a program speaks with the decode helper (decision 0247 as
//! decision 0421 amends it): fixed binary messages on the one framed
//! channel of the desktop's helpers (`atomos_confinement::channel`,
//! decision 0350), each one message of at most [`LONGEST_MESSAGE`] bytes,
//! every number little-endian, each side reading the other's by its kind
//! of message: [`Requests`], [`Answers`].
//!
//! - **The request**, the parent's, [`REQUEST_LENGTH`] bytes: [`MAGIC`], the
//!   size asked for -- a box the frame is to fill ([`Size::Fitted`]), or the
//!   picture whole ([`Size::Whole`]) --, the region of the picture asked
//!   for, in the orientation it is stored in, or all of it, and the pixels
//!   asked for ([`Pixels`]): finished -- grey or RGB, converted into the
//!   colour space asked for -- or the planes as the decoder made them, with
//!   their colour, for a program that finishes them on the graphics card.
//!   The box is the screen's: in the orientation the picture is shown in,
//!   which the helper, knowing the picture's metadata, turns back to the
//!   stored pixels'. For a request no person made, it carries the most
//!   bytes its decode may hold ([`Request::holding_at_most`]): a picture
//!   that would hold more is refused by its count, from its header, before
//!   its pixels are allocated. Beside it comes one descriptor, the frame's
//!   memory: a memory file the parent made, empty and open to sealing,
//!   which the helper writes the frame's pixels into.
//! - **The answer**, the helper's: either a [`Message::Refused`] with why --
//!   for a picture refused at a bound, which bound it met and the sides
//!   the picture declares where they were read -- or a
//!   [`Message::Metadata`] -- the orientation the picture is shown
//!   in, as the one metadata engine reads it in the helper
//!   (`atomos_metadata::Record::orientation`, decisions 0233 and 0315), in
//!   a block of at most one byte ([`metadata`]) -- followed by a
//!   [`Message::Frame`], whose [`Header`] says the picture's stored size,
//!   the region and the codec's reduction the frame is of, and the frame's
//!   `atomos-raster` form -- its size, layout, samples, alpha and H.273
//!   code points -- once its pixels are in the memory, its planes one after
//!   another without padding, and what of the file the helper dropped to
//!   show it, and why ([`Dropped`]). The parent then seals the memory
//!   against every change and holds its length to the header
//!   ([`crate::client`]).
//!
//! The helper never resizes (decision 0421 point 7): a frame is its region
//! of the picture at the codec's nearest reduced scale at or above the box
//! -- a JPEG's scaled inverse DCT, a half, a quarter or an eighth of each
//! side --, the picture's own scale where the codec has none, and scaling
//! it to the box is drawing, the program's, on the graphics card.
//!
//! The helper hands over no descriptor, only messages. A descriptor's send
//! is refused (`ETOOMANYREFS`) while its sender's user has more
//! descriptors in flight than the sender may open (`RLIMIT_NOFILE`), and
//! the helper may open eight: its sends would be refused whenever the
//! person's other processes pass more at the moment -- a compositor's
//! buffers, a bus's descriptors. The parent sends one under its own limit,
//! as every program does.
//!
//! A frame's pixels are as the file stores them: never turned by the
//! orientation the metadata names, which the program applies as it shows
//! them (the Image Viewer model's `pipeline::Source` does).
//!
//! The reader of every message, [`read`], and of the request,
//! [`Request::read`], are total and pure: every input is a value that holds
//! to the bounds below or a [`Malformed`] that says why, never a panic
//! (both fuzzed in `read_picture_message`), and so is the reader of a
//! metadata block, [`orientation`], which takes none but the blocks
//! [`metadata`] writes. What a message is checked against beyond itself --
//! the frame against the request, its memory against its header -- is the
//! client's ([`crate::client`]).

use std::num::NonZeroU16;

use atomos_confinement::channel::Messages;
use atomos_metadata::Orientation;
use atomos_raster::{
    Alpha, Channels, ChromaLocation, CodePoints, Colour as RasterColour, ColourPrimaries, Form,
    LONGEST_SIDE, Layout, MatrixCoefficients, Planar, Refused, Region, Reserved, Sample,
    SampleRange, Significant, Subsampling, TransferCharacteristics, bounded,
};
use atomos_syscall::fs::FileType;

/// The program's requests, as the helper reads them from its channel: one
/// a message, the frame's memory beside it -- a memory file, a regular
/// one.
#[derive(Debug, Clone, Copy)]
pub struct Requests;

impl Messages for Requests {
    const LONGEST: usize = REQUEST_LENGTH;
    type Message<'a> = Request;
    type Malformed = Malformed;

    fn read(bytes: &[u8]) -> Result<Request, Malformed> {
        Request::read(bytes)
    }

    fn descriptors(_: &Request) -> &'static [FileType] {
        &[FileType::RegularFile]
    }
}

/// The helper's answers, as the program reads them from its channel: one
/// a message, no descriptor beside it.
#[derive(Debug, Clone, Copy)]
pub struct Answers;

impl Messages for Answers {
    const LONGEST: usize = LONGEST_MESSAGE;
    type Message<'a> = Message;
    type Malformed = Malformed;

    fn read(bytes: &[u8]) -> Result<Message, Malformed> {
        read(bytes)
    }

    fn descriptors(_: &Message) -> &'static [FileType] {
        &[]
    }
}

/// The processor time the helper is given for a picture, in seconds:
/// thirty, within which a picture at the limit of pixels decodes and
/// converts on the development host (decision 0247 §9). It is the
/// helper's own limit, which ends its work, and the Document Scanner's
/// deadline for a frame takes it; every other program waits by its own
/// deadline (Files a thumbnail's, the Settings their services').
pub const PROCESSOR_SECONDS: u64 = 30;

/// The bytes every message begins with.
pub const MAGIC: [u8; 4] = *b"ATPI";

/// The bytes of a request.
pub const REQUEST_LENGTH: usize = 34;

/// The bytes of a frame's message.
pub const FRAME_LENGTH: usize = 52;

/// The bytes of a refusal: its code, and the sides the picture declares,
/// nought where the refusal names none.
pub const REFUSED_LENGTH: usize = 14;

/// The bytes of a metadata message before its block.
pub const METADATA_HEADER_LENGTH: usize = 5;

/// The bytes of the longest metadata block a message may carry: 65,527,
/// the longest EXIF block a JPEG's `APP1` segment holds, the bound of the
/// record the helper handed over before decision 0315. Its block names the
/// orientation alone now ([`metadata`]), and the client takes no other;
/// the bound is the protocol's still, the room of the engine's own
/// encoding of the whole record (decision 0247 as amended by 0315).
pub const LONGEST_METADATA: usize = 65_527;

/// The bytes of the longest message: a metadata message whose block is the
/// longest one may carry. Within the 64 KiB of the archive reader's
/// messages (roadmap M12.26).
pub const LONGEST_MESSAGE: usize = METADATA_HEADER_LENGTH + LONGEST_METADATA;

/// The bytes of a picture's file the helper reads at most: a picture longer
/// is refused, unread beyond them. Four times the largest camera files of
/// 2026 (a 100-megapixel JPEG is some 60 MB), and well inside the helper's
/// memory.
pub const MAXIMUM_IMAGE_BYTES: u64 = 256 << 20;

/// The reductions a codec decodes at: the denominators of a side's scale,
/// a JPEG's scaled inverse DCT's and the whole picture's one.
pub const REDUCTIONS: [u8; 4] = [1, 2, 4, 8];

/// The message kinds, as their tag byte says them.
const METADATA: u8 = 1;
/// A frame.
const FRAME: u8 = 2;
/// A refusal.
const REFUSED: u8 = 3;

/// The size of the frame asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Size {
    /// The region at the smallest scale the codec has that fills a box of
    /// this width and height, each 1 to `LONGEST_SIDE`, in the orientation
    /// it is shown in: the box the region fits into with its proportions
    /// kept ([`fitted`]) lies within the frame.
    Fitted {
        /// The box's width.
        width: u32,
        /// The box's height.
        height: u32,
    },
    /// The region as large as it is stored.
    Whole,
}

/// The colour space finished pixels are asked in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Colour {
    /// The picture's own where it is sRGB or Display P3, its pixels as they
    /// are; BT.2020's primaries with sRGB's transfer for any other, its
    /// pixels converted: the space of a document's first layer (the
    /// research's §7.4).
    Native,
    /// The space of these code points, the pixels converted into it where
    /// the picture's is another: a layer added to a document of that space.
    /// Its matrix the identity and its range full -- finished pixels are
    /// R'G'B' or grey --, its primaries and transfer specified.
    Into(CodePoints),
}

impl Colour {
    /// Whether it is one a request may ask for.
    fn askable(self) -> bool {
        match self {
            Self::Native => true,
            Self::Into(points) => {
                points.matrix == MatrixCoefficients::Identity
                    && points.range == SampleRange::Full
                    && points.primaries != ColourPrimaries::Unspecified
                    && points.transfer != TransferCharacteristics::Unspecified
            }
        }
    }
}

/// The pixels asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Pixels {
    /// Grey or RGB, an alpha after them where the picture has one, straight,
    /// of eight bits or sixteen, in the colour asked for: pixels a program
    /// shows as they are.
    Finished(Colour),
    /// The planes as the decoder made them -- its Y'CbCr where it hands
    /// them, or its grey or RGB -- with their colour as H.273's code points,
    /// for a program that finishes them on the graphics card. A picture
    /// whose colour only an ICC profile describes is converted into
    /// BT.2020's primaries with sRGB's transfer first, as a finished one
    /// of [`Colour::Native`] is.
    Planes,
}

/// A request: the size, the region and the pixels asked for, and the most
/// its decode may hold where the request bounds it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Request {
    size: Size,
    region: Option<Region>,
    pixels: Pixels,
    most: Option<NonZeroU16>,
}

impl Request {
    /// The request for the picture's frame that fills a box of `width` by
    /// `height`, of `pixels`.
    ///
    /// # Errors
    ///
    /// [`Malformed::Box`] for a side outside 1 to `LONGEST_SIDE`;
    /// [`Malformed::Colour`] for a colour no request may ask for.
    pub fn fitted(width: u32, height: u32, pixels: Pixels) -> Result<Self, Malformed> {
        if !(side(width) && side(height)) {
            return Err(Malformed::Box { width, height });
        }
        Self::of(Size::Fitted { width, height }, None, pixels)
    }

    /// The request for the whole picture, of `pixels`.
    ///
    /// # Errors
    ///
    /// [`Malformed::Colour`] for a colour no request may ask for.
    pub fn whole(pixels: Pixels) -> Result<Self, Malformed> {
        Self::of(Size::Whole, None, pixels)
    }

    /// The request for `region` of the picture, in the orientation it is
    /// stored in, instead of all of it.
    ///
    /// # Errors
    ///
    /// [`Malformed::Region`] for a region without a pixel or reaching past
    /// `LONGEST_SIDE`.
    pub fn of_region(self, region: Region) -> Result<Self, Malformed> {
        Self::of(self.size, Some(region), self.pixels).map(|request| Self {
            most: self.most,
            ..request
        })
    }

    /// The request, its decode bounded to `mebibytes` (attack-r30-1): the
    /// pixels decoded, their colours converted beside them and the frame
    /// together, which a picture past it is refused by
    /// ([`Refusal::TooManyPixels`]) before they are allocated. A request no
    /// person made -- a folder's thumbnail -- holds a picture to what that
    /// caller would hold, below the helper's own bound
    /// ([`atomos_raster::MOST_PIXELS`]), which every other request keeps.
    #[must_use]
    pub fn holding_at_most(self, mebibytes: NonZeroU16) -> Self {
        Self {
            most: Some(mebibytes),
            ..self
        }
    }

    /// The request of `size`, `region` and `pixels`, each held to the
    /// protocol's bounds.
    fn of(size: Size, region: Option<Region>, pixels: Pixels) -> Result<Self, Malformed> {
        if let Some(region) = region
            && !region.within(LONGEST_SIDE, LONGEST_SIDE)
        {
            return Err(Malformed::Region {
                x: region.x,
                y: region.y,
                width: region.width,
                height: region.height,
            });
        }
        if let Pixels::Finished(colour) = pixels
            && !colour.askable()
        {
            return Err(Malformed::Colour);
        }
        Ok(Self {
            size,
            region,
            pixels,
            most: None,
        })
    }

    /// The size asked for.
    #[must_use]
    pub fn size(self) -> Size {
        self.size
    }

    /// The region asked for; none for the whole picture.
    #[must_use]
    pub fn region(self) -> Option<Region> {
        self.region
    }

    /// The pixels asked for.
    #[must_use]
    pub fn pixels(self) -> Pixels {
        self.pixels
    }

    /// The most bytes the decode may hold, where the request bounds it.
    #[must_use]
    pub fn most_bytes(self) -> Option<u64> {
        self.most.map(|mebibytes| u64::from(mebibytes.get()) << 20)
    }

    /// The request as the parent writes it: the magic; the kind -- 1 a
    /// box, 2 whole --; the pixels -- 1 finished in the picture's own
    /// space, 2 finished into a space, 3 planes --; the space's primaries
    /// and transfer, nought where none is asked; the box's width and
    /// height, nought for the whole picture; the region's left, top,
    /// width and height, all nought for the whole picture; and the most
    /// mebibytes its decode may hold in two bytes, nought where it is
    /// unbounded below the helper's own bound.
    #[must_use]
    pub fn bytes(self) -> [u8; REQUEST_LENGTH] {
        let mut bytes = [0; REQUEST_LENGTH];
        bytes[..4].copy_from_slice(&MAGIC);
        let (kind, width, height) = match self.size {
            Size::Fitted { width, height } => (1, width, height),
            Size::Whole => (2, 0, 0),
        };
        bytes[4] = kind;
        let (pixels, primaries, transfer) = match self.pixels {
            Pixels::Finished(Colour::Native) => (1, 0, 0),
            Pixels::Finished(Colour::Into(points)) => {
                (2, points.primaries.code(), points.transfer.code())
            }
            Pixels::Planes => (3, 0, 0),
        };
        bytes[5] = pixels;
        bytes[6] = primaries;
        bytes[7] = transfer;
        let region = self.region.unwrap_or(Region {
            x: 0,
            y: 0,
            width: 0,
            height: 0,
        });
        for (at, word) in [
            width,
            height,
            region.x,
            region.y,
            region.width,
            region.height,
        ]
        .into_iter()
        .enumerate()
        {
            bytes[8 + 4 * at..12 + 4 * at].copy_from_slice(&word.to_le_bytes());
        }
        bytes[32..].copy_from_slice(&self.most.map_or(0, NonZeroU16::get).to_le_bytes());
        bytes
    }

    /// A request as the helper reads it.
    ///
    /// # Errors
    ///
    /// [`Malformed::Length`] for other than [`REQUEST_LENGTH`] bytes,
    /// [`Malformed::Magic`], [`Malformed::Kind`], [`Malformed::Pixels`],
    /// [`Malformed::Colour`] for a space no request may ask for or one
    /// beside other pixels than finished ones, [`Malformed::Box`] for a
    /// box outside the bounds or one given with the whole picture, and
    /// [`Malformed::Region`].
    pub fn read(input: &[u8]) -> Result<Self, Malformed> {
        let bytes: &[u8; REQUEST_LENGTH] = input.try_into().map_err(|_| Malformed::Length {
            expected: REQUEST_LENGTH,
            length: input.len(),
        })?;
        if bytes[..4] != MAGIC {
            return Err(Malformed::Magic);
        }
        let pixels = match (bytes[5], bytes[6], bytes[7]) {
            (1, 0, 0) => Pixels::Finished(Colour::Native),
            (2, primaries, transfer) => {
                let points = CodePoints {
                    primaries: ColourPrimaries::from_code(primaries)
                        .map_err(|_| Malformed::Colour)?,
                    transfer: TransferCharacteristics::from_code(transfer)
                        .map_err(|_| Malformed::Colour)?,
                    matrix: MatrixCoefficients::Identity,
                    range: SampleRange::Full,
                };
                Pixels::Finished(Colour::Into(points))
            }
            (3, 0, 0) => Pixels::Planes,
            (1 | 3, _, _) => return Err(Malformed::Colour),
            (pixels, _, _) => return Err(Malformed::Pixels { pixels }),
        };
        let [width, height, x, y, region_width, region_height] =
            [8, 12, 16, 20, 24, 28].map(|at| word(bytes, at));
        let region = (region_width, region_height) != (0, 0) || (x, y) != (0, 0);
        let most = NonZeroU16::new(u16::from_le_bytes([bytes[32], bytes[33]]));
        let request = match bytes[4] {
            1 => Self::fitted(width, height, pixels)?,
            2 if width == 0 && height == 0 => Self::whole(pixels)?,
            2 => return Err(Malformed::Box { width, height }),
            kind => return Err(Malformed::Kind { kind }),
        };
        let request = if region {
            request.of_region(Region {
                x,
                y,
                width: region_width,
                height: region_height,
            })?
        } else {
            request
        };
        Ok(Self { most, ..request })
    }
}

/// The formats the helper decodes, told by their first bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Format {
    /// JPEG (ITU-T T.81), its JFIF and Exif forms.
    Jpeg,
    /// PNG (ISO/IEC 15948, the W3C's third edition).
    Png,
}

impl Format {
    /// Every format, in the order of its code.
    pub const ALL: [Self; 2] = [Self::Jpeg, Self::Png];

    /// Its code in a message: 1 and up.
    #[must_use]
    pub fn code(self) -> u8 {
        match self {
            Self::Jpeg => 1,
            Self::Png => 2,
        }
    }

    /// The format of a code, where it is one.
    #[must_use]
    pub fn of_code(code: u8) -> Option<Self> {
        Self::ALL.into_iter().find(|format| format.code() == code)
    }

    /// Its name in words, as a message says it.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Jpeg => "JPEG",
            Self::Png => "PNG",
        }
    }

    /// The format whose first bytes `first` begins with -- PNG's signature,
    /// a JPEG's start of image and first marker -- never by a name its file
    /// was given; none for any other.
    #[must_use]
    pub fn of_signature(first: &[u8]) -> Option<Self> {
        if first.starts_with(&atomos_png::SIGNATURE) {
            Some(Self::Png)
        } else if first.starts_with(b"\xff\xd8\xff") {
            Some(Self::Jpeg)
        } else {
            None
        }
    }
}

/// A frame's header: the picture as stored, the region of it and the
/// codec's reduction the frame is of, and the frame's form. A record: what
/// [`read`] checks it by holds for every header read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Header {
    /// The picture's format.
    pub format: Format,
    /// The width the picture is stored at, 1 to `LONGEST_SIDE`.
    pub stored_width: u32,
    /// The height it is stored at, 1 to `LONGEST_SIDE`; the two at most
    /// `MOST_PIXELS` together.
    pub stored_height: u32,
    /// The region of the stored picture the frame is of, within it.
    pub region: Region,
    /// The denominator of the codec's scale the frame was decoded at, one
    /// of [`REDUCTIONS`].
    pub reduction: u8,
    /// The frame's width: the region's at the reduction ([`reduced`]).
    pub width: u32,
    /// The frame's height, as its width.
    pub height: u32,
    /// How its samples lie in its planes.
    pub layout: Layout,
    /// What a sample is.
    pub sample: Sample,
    /// What its alpha is.
    pub alpha: Alpha,
    /// Its colour.
    pub colour: CodePoints,
    /// Whether the file holds images beside the one decoded -- a JPEG's
    /// further pictures, which the metadata engine finds (a Multi-Picture
    /// index or data after its end), a PNG's animation, which its decoder
    /// does: no save of the picture keeps them.
    pub more_images: bool,
    /// What of the file the helper dropped to make the frame, and why --
    /// the frame shows the picture without it --; none where it dropped
    /// nothing it says.
    pub dropped: Option<Dropped>,
}

/// What of a picture's file the helper dropped, showing the picture
/// without it, and why: the owner's "detect and warn", said so that the
/// program writes it to the journal (03-colouradopt3 (e)). A profile
/// dropped is a picture shown in sRGB, as every viewer shows one without a
/// profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error)]
pub enum Dropped {
    /// The picture's ICC profile is longer than a profile may be: nothing
    /// past the bound was decoded or copied (`atomos_colour::Embedded`).
    #[error("its ICC profile is longer than a profile may be")]
    ProfileBound,
    /// The picture's ICC profile's tag table asks more of its reading than
    /// a profile may (`atomos_colour::table`).
    #[error("its ICC profile's tag table asks more of its reading than a profile may")]
    ProfileTable,
}

impl Dropped {
    /// Everything the helper says it dropped, in the order of its code.
    pub const ALL: [Self; 2] = [Self::ProfileBound, Self::ProfileTable];

    /// Its code in a frame's message: 1 and up, nought for nothing
    /// dropped.
    #[must_use]
    pub fn code(self) -> u8 {
        match self {
            Self::ProfileBound => 1,
            Self::ProfileTable => 2,
        }
    }

    /// What a code says was dropped: `Some(None)` for nought, nothing
    /// dropped; none for a code that names nothing.
    #[must_use]
    pub fn of_code(code: u8) -> Option<Option<Self>> {
        if code == 0 {
            return Some(None);
        }
        Self::ALL
            .into_iter()
            .find(|dropped| dropped.code() == code)
            .map(Some)
    }
}

impl Header {
    /// The frame's form, as `atomos-raster` describes pixels in memory.
    #[must_use]
    pub fn form(&self) -> Form {
        Form {
            width: self.width,
            height: self.height,
            layout: self.layout,
            sample: self.sample,
            alpha: self.alpha,
            colour: RasterColour::CodePoints(self.colour),
        }
    }

    /// The bytes of the frame's pixels: its planes one after another
    /// without padding.
    #[must_use]
    pub fn length(&self) -> u64 {
        self.form()
            .packed_length()
            .and_then(|length| u64::try_from(length).ok())
            .unwrap_or(u64::MAX)
    }
}

/// The sides a picture declares in its header, as a refusal at a bound
/// carries them: each one or more.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Sides {
    /// The width it declares.
    pub width: u32,
    /// The height it declares.
    pub height: u32,
}

/// Why the helper made no frame, as it says it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error)]
pub enum Refusal {
    /// The picture's file could not be read.
    #[error("the picture's file could not be read")]
    Unreadable,
    /// The file is longer than [`MAXIMUM_IMAGE_BYTES`].
    #[error("the picture's file is longer than the helper reads")]
    TooLarge,
    /// The file is no JPEG and no PNG, by its first bytes.
    #[error("the file is no JPEG and no PNG")]
    Unsupported,
    /// The picture declares a side longer than [`LONGEST_SIDE`]: refused
    /// by its header, before a pixel is allocated.
    #[error("the picture declares a side longer than the helper decodes")]
    SideTooLong(Sides),
    /// The picture declares more pixels than
    /// [`atomos_raster::MOST_PIXELS`], its decode needs more memory than
    /// the helper's bound of them gives it (decision 0247's amendment of
    /// 2026-12-23), or more than the request's own bound
    /// ([`Request::holding_at_most`]): its sides where its header was read,
    /// none where the decode stopped before.
    #[error("the picture needs more memory to decode than the helper gives it")]
    TooManyPixels(Option<Sides>),
    /// The decoder refused the picture.
    #[error("the decoder refused the picture")]
    Corrupt,
    /// The picture's colours could not be converted into the space asked
    /// for.
    #[error("the picture's colours could not be converted")]
    Colour,
    /// The frame's pixels could not be written into the memory its request
    /// brought.
    #[error("the frame could not be written into its memory")]
    Memory,
    /// The region asked for lies outside the picture.
    #[error("the region asked for lies outside the picture")]
    Region,
}

impl Refusal {
    /// Its code in a refusal: 2 and up. Code 1 is none: a request that
    /// does not read ends the helper's work unanswered (decision 0350), so
    /// the refusal that said it is gone, and a code 1 does not read.
    #[must_use]
    pub fn code(self) -> u8 {
        match self {
            Self::Unreadable => 2,
            Self::TooLarge => 3,
            Self::Unsupported => 4,
            Self::TooManyPixels(_) => 5,
            Self::Corrupt => 6,
            Self::Colour => 7,
            Self::Memory => 8,
            Self::SideTooLong(_) => 9,
            Self::Region => 10,
        }
    }

    /// The sides it carries: a side too long's, and too many pixels' where
    /// the header was read; none for every other.
    #[must_use]
    pub fn sides(self) -> Option<Sides> {
        match self {
            Self::SideTooLong(sides) => Some(sides),
            Self::TooManyPixels(sides) => sides,
            Self::Unreadable
            | Self::TooLarge
            | Self::Unsupported
            | Self::Corrupt
            | Self::Colour
            | Self::Memory
            | Self::Region => None,
        }
    }

    /// The refusal of `code` carrying `width` by `height`, as a refusal's
    /// message says it: the sides nought where it names none, both of
    /// them a side of a picture where it does -- one longer than
    /// [`LONGEST_SIDE`] for a side too long, both within it for too many
    /// pixels.
    ///
    /// # Errors
    ///
    /// [`Malformed::Code`] for a code that names none,
    /// [`Malformed::Sides`] for sides its code does not carry.
    pub fn of(code: u8, width: u32, height: u32) -> Result<Self, Malformed> {
        let none = (width, height) == (0, 0);
        let sides = Sides { width, height };
        let malformed = Malformed::Sides {
            code,
            width,
            height,
        };
        let bare = |refusal: Self| if none { Ok(refusal) } else { Err(malformed) };
        let carried = |fits: bool| if fits { Ok(sides) } else { Err(malformed) };
        match code {
            2 => bare(Self::Unreadable),
            3 => bare(Self::TooLarge),
            4 => bare(Self::Unsupported),
            5 if none => Ok(Self::TooManyPixels(None)),
            5 => carried(side(width) && side(height)).map(|sides| Self::TooManyPixels(Some(sides))),
            6 => bare(Self::Corrupt),
            7 => bare(Self::Colour),
            8 => bare(Self::Memory),
            9 => carried(width >= 1 && height >= 1 && width.max(height) > LONGEST_SIDE)
                .map(Self::SideTooLong),
            10 => bare(Self::Region),
            code => Err(Malformed::Code {
                field: "refusal",
                code,
            }),
        }
    }
}

/// A message of the helper's.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Message {
    /// The picture's metadata: the block [`metadata`] writes of the
    /// orientation it is shown in, which [`orientation`] reads.
    Metadata(Vec<u8>),
    /// A frame's header; its pixels are in the memory its request brought.
    Frame(Header),
    /// No frame, and why.
    Refused(Refusal),
}

impl Message {
    /// The message as the helper writes it. A frame's: the format; the
    /// layout in four bytes -- 1 and the channels' code (1 grey, 2 grey and
    /// alpha, 3 RGB, 4 BGR, 5 RGBA, 6 BGRA, 7 ARGB, 8 ABGR), or 2, the
    /// subsampling's code (1 4:4:4, 2 4:2:2, 3 4:2:0, 4 4:1:1, 5 4:4:0), the
    /// chroma sample location type and the alpha plane's flag --; the
    /// sample in two -- 1 eight bits, 2 sixteen with its significant bits,
    /// 3 and 4 floats of 16 and 32 bits --; the alpha (0 none, 1 straight,
    /// 2 premultiplied); the four code points in `cICP`'s order; the flag
    /// of more images; the stored width and height, the region's left,
    /// top, width and height, the reduction, the frame's width and
    /// height, and the code of what the helper dropped, nought for
    /// nothing. A refusal's: its code, and the sides it carries, nought
    /// where it carries none.
    #[must_use]
    pub fn bytes(&self) -> Vec<u8> {
        let mut bytes = MAGIC.to_vec();
        match self {
            Self::Metadata(block) => {
                bytes.push(METADATA);
                bytes.extend_from_slice(block);
            }
            Self::Frame(header) => {
                bytes.extend([FRAME, header.format.code()]);
                bytes.extend(layout_bytes(header.layout));
                bytes.extend(sample_bytes(header.sample));
                bytes.push(alpha_code(header.alpha));
                bytes.extend(header.colour.codes());
                bytes.push(u8::from(header.more_images));
                for word in [
                    header.stored_width,
                    header.stored_height,
                    header.region.x,
                    header.region.y,
                    header.region.width,
                    header.region.height,
                ] {
                    bytes.extend_from_slice(&word.to_le_bytes());
                }
                bytes.push(header.reduction);
                for word in [header.width, header.height] {
                    bytes.extend_from_slice(&word.to_le_bytes());
                }
                bytes.push(header.dropped.map_or(0, Dropped::code));
            }
            Self::Refused(refusal) => {
                bytes.extend([REFUSED, refusal.code()]);
                let sides = refusal.sides().unwrap_or(Sides {
                    width: 0,
                    height: 0,
                });
                bytes.extend_from_slice(&sides.width.to_le_bytes());
                bytes.extend_from_slice(&sides.height.to_le_bytes());
            }
        }
        bytes
    }
}

/// A request or a message that does not read.
#[derive(Debug, Clone, Copy, PartialEq, thiserror::Error)]
pub enum Malformed {
    /// It does not begin with [`MAGIC`].
    #[error("it does not begin with the decode helper's magic")]
    Magic,
    /// Its length is not its kind's.
    #[error("it is {length} bytes long, and its kind is {expected}")]
    Length {
        /// Its kind's length, or the most its kind holds.
        expected: usize,
        /// Its length.
        length: usize,
    },
    /// Its tag names no message.
    #[error("its tag {tag} names no message")]
    Tag {
        /// The tag.
        tag: u8,
    },
    /// A request's kind is neither a box nor the whole picture.
    #[error("the request's kind {kind} is neither a box nor the whole picture")]
    Kind {
        /// The kind.
        kind: u8,
    },
    /// A request's pixels are neither finished nor planes.
    #[error("the request's pixels {pixels} are neither finished nor planes")]
    Pixels {
        /// Their code.
        pixels: u8,
    },
    /// A request's colour space is none a request may ask for, or one is
    /// given beside other pixels than finished ones.
    #[error("the request's colour space is none it may ask for")]
    Colour,
    /// A box outside 1 to `LONGEST_SIDE` a side, or one beside the whole
    /// picture.
    #[error("a box of {width} by {height} pixels is outside the bounds of its request")]
    Box {
        /// Its width.
        width: u32,
        /// Its height.
        height: u32,
    },
    /// A region without a pixel, or one reaching past its picture or past
    /// `LONGEST_SIDE`.
    #[error("a region of {width} by {height} at {x}, {y} is outside its picture")]
    Region {
        /// Its left.
        x: u32,
        /// Its top.
        y: u32,
        /// Its width.
        width: u32,
        /// Its height.
        height: u32,
    },
    /// A frame's format, layout, sample, alpha, code point or dropped part,
    /// or a refusal's code, names none.
    #[error("the frame's {field} {code} names none")]
    Code {
        /// Which: format, layout, sample, alpha, a code point, the dropped
        /// part or the refusal.
        field: &'static str,
        /// The code.
        code: u8,
    },
    /// A flag that is neither nought nor one.
    #[error("the frame's flag {flag} is neither nought nor one")]
    Flag {
        /// The flag.
        flag: u8,
    },
    /// A picture stored with a side outside 1 to `LONGEST_SIDE`, or with
    /// more pixels than `MOST_PIXELS`.
    #[error("a picture stored at {width} by {height} pixels is outside the bounds")]
    Stored {
        /// Its width.
        width: u32,
        /// Its height.
        height: u32,
    },
    /// A reduction that is none of [`REDUCTIONS`].
    #[error("a reduction of 1 in {reduction} is none a codec decodes at")]
    Reduction {
        /// The reduction.
        reduction: u8,
    },
    /// A frame of another size than its region at its reduction.
    #[error("a frame of {width} by {height} pixels is not its region at its reduction")]
    Frame {
        /// Its width.
        width: u32,
        /// Its height.
        height: u32,
    },
    /// A frame's form that no raster has: its alpha against its layout's,
    /// or its colour against its samples.
    #[error("the frame's form is no raster's")]
    Form(#[source] Refused),
    /// A refusal's sides are not the ones its code carries: nought for a
    /// refusal at no bound, a side longer than the helper decodes for a
    /// side too long, sides within it or none for too many pixels.
    #[error("a refusal of code {code} does not carry sides of {width} by {height} pixels")]
    Sides {
        /// The refusal's code.
        code: u8,
        /// The width it carries.
        width: u32,
        /// The height it carries.
        height: u32,
    },
}

/// Whether `length` is a side a picture or a box may have.
fn side(length: u32) -> bool {
    (1..=LONGEST_SIDE).contains(&length)
}

/// The four bytes at `at` of `bytes` as a little-endian `u32`; the caller
/// checked they are there.
fn word(bytes: &[u8], at: usize) -> u32 {
    let mut four = [0; 4];
    four.copy_from_slice(&bytes[at..at + 4]);
    u32::from_le_bytes(four)
}

/// The channels of an interleaved frame, in the order of their codes.
const CHANNELS: [Channels; 8] = Channels::ORDERS;

/// The subsamplings of a planar frame, in the order of their codes.
const SUBSAMPLINGS: [Subsampling; 5] = Subsampling::ALL;

/// The four bytes of `layout`.
fn layout_bytes(layout: Layout) -> [u8; 4] {
    let code = |at: Option<usize>| at.and_then(|at| u8::try_from(at + 1).ok()).unwrap_or(0);
    match layout {
        Layout::Interleaved(channels) => [
            1,
            code(CHANNELS.iter().position(|&known| known == channels)),
            0,
            0,
        ],
        Layout::Planar(planar) => [
            2,
            code(
                SUBSAMPLINGS
                    .iter()
                    .position(|&known| known == planar.subsampling),
            ),
            planar.siting.code(),
            u8::from(planar.alpha),
        ],
    }
}

/// The layout of `bytes`.
fn read_layout(bytes: [u8; 4]) -> Result<Layout, Malformed> {
    let code = |code: u8| Malformed::Code {
        field: "layout",
        code,
    };
    let nth = |code: u8| usize::from(code).checked_sub(1);
    match bytes {
        [1, channels, 0, 0] => nth(channels)
            .and_then(|at| CHANNELS.get(at))
            .map(|&channels| Layout::Interleaved(channels))
            .ok_or(code(channels)),
        [2, subsampling, siting, alpha] => {
            let subsampling = nth(subsampling)
                .and_then(|at| SUBSAMPLINGS.get(at))
                .copied()
                .ok_or(code(subsampling))?;
            let siting = ChromaLocation::from_code(siting).map_err(|_| code(siting))?;
            let alpha = flag(alpha)?;
            Ok(Layout::Planar(Planar {
                subsampling,
                siting,
                alpha,
            }))
        }
        [kind, ..] => Err(code(kind)),
    }
}

/// The two bytes of `sample`.
fn sample_bytes(sample: Sample) -> [u8; 2] {
    match sample {
        Sample::U8 => [1, 0],
        Sample::U16(significant) => [2, significant.bits()],
        Sample::F16 => [3, 0],
        Sample::F32 => [4, 0],
    }
}

/// The sample of `bytes`.
fn read_sample(bytes: [u8; 2]) -> Result<Sample, Malformed> {
    let code = |code: u8| Malformed::Code {
        field: "sample",
        code,
    };
    match bytes {
        [1, 0] => Ok(Sample::U8),
        [2, bits] => Significant::new(bits)
            .map(Sample::U16)
            .map_err(|_| code(bits)),
        [3, 0] => Ok(Sample::F16),
        [4, 0] => Ok(Sample::F32),
        [1 | 3 | 4, other] => Err(code(other)),
        [kind, _] => Err(code(kind)),
    }
}

/// The code of `alpha`.
fn alpha_code(alpha: Alpha) -> u8 {
    match alpha {
        Alpha::None => 0,
        Alpha::Straight => 1,
        Alpha::Premultiplied => 2,
    }
}

/// The alpha of `code`.
fn read_alpha(code: u8) -> Result<Alpha, Malformed> {
    match code {
        0 => Ok(Alpha::None),
        1 => Ok(Alpha::Straight),
        2 => Ok(Alpha::Premultiplied),
        code => Err(Malformed::Code {
            field: "alpha",
            code,
        }),
    }
}

/// The flag `byte`.
fn flag(byte: u8) -> Result<bool, Malformed> {
    match byte {
        0 => Ok(false),
        1 => Ok(true),
        flag => Err(Malformed::Flag { flag }),
    }
}

/// The metadata block of a picture shown in `orientation`: empty where it
/// is upright -- the file names no turn, or names the upright one --, else
/// the one byte of its EXIF value, 2 to 8 (CIPA DC-008-2023, tag 0x0112).
#[must_use]
pub fn metadata(orientation: Orientation) -> Vec<u8> {
    if orientation == Orientation::UPRIGHT {
        return Vec::new();
    }
    // An EXIF value is 1 to 8: its low byte is all of it.
    let [value, _] = orientation.exif().to_le_bytes();
    vec![value]
}

/// The orientation a metadata block names, read as [`metadata`] writes it:
/// upright for the empty block, the turn of an EXIF value 2 to 8 for its
/// one byte; none for any other block, which a helper the picture took
/// over may send and the client refuses. A helper can say no more in it
/// than a file could: one of the eight orientations.
#[must_use]
pub fn orientation(block: &[u8]) -> Option<Orientation> {
    match *block {
        [] => Some(Orientation::UPRIGHT),
        [value] if value != 1 => Orientation::of_exif(u16::from(value)),
        _ => None,
    }
}

/// A message as the parent reads it, whole: one datagram.
///
/// # Errors
///
/// [`Malformed::Magic`], [`Malformed::Tag`], [`Malformed::Length`] for
/// other than its kind's length or a metadata block longer than
/// [`LONGEST_METADATA`]; for a frame, [`Malformed::Code`],
/// [`Malformed::Flag`], [`Malformed::Stored`], [`Malformed::Region`],
/// [`Malformed::Reduction`], [`Malformed::Frame`] and [`Malformed::Form`];
/// for a refusal, [`Malformed::Code`] and [`Malformed::Sides`].
pub fn read(input: &[u8]) -> Result<Message, Malformed> {
    if input.get(..4).is_none_or(|magic| magic != MAGIC) {
        return Err(Malformed::Magic);
    }
    let Some(&tag) = input.get(4) else {
        return Err(Malformed::Length {
            expected: METADATA_HEADER_LENGTH,
            length: input.len(),
        });
    };
    let exactly = |expected: usize| {
        if input.len() == expected {
            Ok(())
        } else {
            Err(Malformed::Length {
                expected,
                length: input.len(),
            })
        }
    };
    match tag {
        METADATA if input.len() <= LONGEST_MESSAGE => {
            Ok(Message::Metadata(input[METADATA_HEADER_LENGTH..].to_vec()))
        }
        METADATA => Err(Malformed::Length {
            expected: LONGEST_MESSAGE,
            length: input.len(),
        }),
        FRAME => {
            exactly(FRAME_LENGTH)?;
            frame(input).map(Message::Frame)
        }
        REFUSED => {
            exactly(REFUSED_LENGTH)?;
            Refusal::of(input[5], word(input, 6), word(input, 10)).map(Message::Refused)
        }
        tag => Err(Malformed::Tag { tag }),
    }
}

/// A frame's header from its message's [`FRAME_LENGTH`] bytes.
fn frame(input: &[u8]) -> Result<Header, Malformed> {
    let format = Format::of_code(input[5]).ok_or(Malformed::Code {
        field: "format",
        code: input[5],
    })?;
    let layout = read_layout([input[6], input[7], input[8], input[9]])?;
    let sample = read_sample([input[10], input[11]])?;
    let alpha = read_alpha(input[12])?;
    let colour = CodePoints::from_codes([input[13], input[14], input[15], input[16]]).map_err(
        |Reserved { code, .. }| Malformed::Code {
            field: "code point",
            code,
        },
    )?;
    let more_images = flag(input[17])?;
    let [
        stored_width,
        stored_height,
        x,
        y,
        region_width,
        region_height,
    ] = [18, 22, 26, 30, 34, 38].map(|at| word(input, at));
    let reduction = input[42];
    let [width, height] = [43, 47].map(|at| word(input, at));
    let dropped = Dropped::of_code(input[51]).ok_or(Malformed::Code {
        field: "dropped part",
        code: input[51],
    })?;
    if !bounded(stored_width, stored_height) {
        return Err(Malformed::Stored {
            width: stored_width,
            height: stored_height,
        });
    }
    let region = Region {
        x,
        y,
        width: region_width,
        height: region_height,
    };
    if !region.within(stored_width, stored_height) {
        return Err(Malformed::Region {
            x,
            y,
            width: region_width,
            height: region_height,
        });
    }
    if !REDUCTIONS.contains(&reduction) {
        return Err(Malformed::Reduction { reduction });
    }
    if (width, height) != reduced(region, reduction) {
        return Err(Malformed::Frame { width, height });
    }
    let header = Header {
        format,
        stored_width,
        stored_height,
        region,
        reduction,
        width,
        height,
        layout,
        sample,
        alpha,
        colour,
        more_images,
        dropped,
    };
    header.form().checked().map_err(Malformed::Form)?;
    Ok(header)
}

/// The size of `region` of a picture decoded at one in `reduction` of each
/// side: from its first pixel's reduced column and row, rounded down, to
/// its end's, rounded up -- the reduced picture's pixels it touches. The
/// helper makes a frame of this size and the parent holds it to it, both
/// by this one function.
#[must_use]
pub fn reduced(region: Region, reduction: u8) -> (u32, u32) {
    let scale = u64::from(reduction.max(1));
    let side = |start: u32, length: u32| {
        let first = u64::from(start) / scale;
        let end = (u64::from(start) + u64::from(length)).div_ceil(scale);
        u32::try_from(end - first).unwrap_or(u32::MAX)
    };
    (side(region.x, region.width), side(region.y, region.height))
}

/// The left and top of `region` of a picture decoded at one in `reduction`
/// of each side: its first pixel's reduced column and row.
#[must_use]
pub fn reduced_origin(region: Region, reduction: u8) -> (u32, u32) {
    let scale = u32::from(reduction.max(1));
    (region.x / scale, region.y / scale)
}

/// The size a picture stored at `width` by `height` is fitted to in a box
/// of `box_width` by `box_height`: its own where it fits, else as large as
/// fits with its proportions kept -- the side the box limits exactly the
/// box's, the other rounded to the nearest pixel and at least one. A frame
/// of its region holds this size of it.
#[must_use]
pub fn fitted(width: u32, height: u32, box_width: u32, box_height: u32) -> (u32, u32) {
    let (wide, high) = (u64::from(width), u64::from(height));
    let (box_wide, box_high) = (u64::from(box_width), u64::from(box_height));
    if wide <= box_wide && high <= box_high {
        return (width, height);
    }
    // The box limits the width where the picture is wider than the box in
    // proportion: width / height >= box width / box height.
    let other = |side: u64, limit: u64, by: u64| {
        let scaled = (side * limit + by / 2) / by.max(1);
        u32::try_from(scaled.max(1)).unwrap_or(u32::MAX)
    };
    if wide * box_high >= high * box_wide {
        (box_width, other(high, box_wide, wide))
    } else {
        (other(wide, box_high, high), box_height)
    }
}

/// The least size a frame of a region of `width` by `height` stored
/// pixels must have to fill a box of `box_width` by `box_height` shown
/// either way round: the larger of its fit into the box and into the box
/// turned, side by side -- the helper decodes before it knows the
/// orientation, and the parent holds a frame to the box as the
/// orientation turns it.
#[must_use]
pub fn least(width: u32, height: u32, box_width: u32, box_height: u32) -> (u32, u32) {
    let along = fitted(width, height, box_width, box_height);
    let across = fitted(width, height, box_height, box_width);
    (along.0.max(across.0), along.1.max(across.1))
}

#[cfg(test)]
mod tests {
    use atomos_metadata::Orientation;

    use super::{LONGEST_MESSAGE, metadata, orientation, word};

    #[test]
    fn the_longest_message_fits_the_archive_readers_bound() {
        const { assert!(LONGEST_MESSAGE <= 64 << 10) };
    }

    /// Technique: partition -- each of the eight orientations, and each
    /// kind of block that names none: the upright value written, a value
    /// outside 1 to 8, two bytes, an EXIF block. Oracle: EXIF's eight
    /// values (CIPA DC-008-2023, tag 0x0112).
    #[test]
    fn a_metadata_block_names_the_orientation_written_and_nothing_else() {
        for value in 1..=8 {
            let shown = Orientation::of_exif(value).expect("a value of EXIF's");
            let block = metadata(shown);
            assert_eq!(block.len(), usize::from(value != 1), "{value}");
            assert_eq!(orientation(&block), Some(shown), "{value}");
        }
        for block in [&[1][..], &[0], &[9], &[6, 6], b"II*\0\x08\0\0\0"] {
            assert_eq!(orientation(block), None, "{block:?}");
        }
    }

    #[test]
    fn a_word_is_read_little_endian() {
        assert_eq!(word(&[0, 1, 2, 3, 4], 1), 0x0403_0201);
    }
}
