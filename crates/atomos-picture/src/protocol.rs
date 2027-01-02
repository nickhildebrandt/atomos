// SPDX-License-Identifier: GPL-3.0-or-later

//! The protocol a program speaks with the decode helper (decision 0247):
//! fixed binary messages on the one framed channel of the desktop's
//! helpers (`atomos_confinement::channel`, decision 0350), each one
//! message of at most [`LONGEST_MESSAGE`] bytes, every number
//! little-endian, each side reading the other's by its kind of message:
//! [`Requests`], [`Answers`].
//!
//! - **The request**, the parent's, [`REQUEST_LENGTH`] bytes: [`MAGIC`], the
//!   size asked for -- a box the frame is fitted into ([`Size::Fitted`]),
//!   or the picture whole ([`Size::Whole`]) --, the colour space wanted
//!   ([`Colour`]), and, for a request no person made, the most bytes its
//!   decode may hold ([`Request::holding_at_most`]): a picture that would
//!   hold more is refused by its count, from its header, before its
//!   pixels are allocated. The box is the screen's: in the orientation the picture
//!   is shown in, which the helper, knowing the picture's metadata, turns
//!   back to the stored pixels' before it fits them. Beside it comes one
//!   descriptor, the frame's memory: a memory file the parent made, empty
//!   and open to sealing, which the helper writes the frame's pixels into.
//! - **The answer**, the helper's: either a [`Message::Refused`] with why --
//!   for a picture refused at a bound, which bound it met and the sides
//!   the picture declares where they were read -- or a
//!   [`Message::Metadata`] -- the orientation the picture is shown
//!   in, as the one metadata engine reads it in the helper
//!   (`atomos_metadata::Record::orientation`, decisions 0233 and 0315), in
//!   a block of at most one byte ([`metadata`]) -- followed by a
//!   [`Message::Frame`], whose [`Header`] says the frame's size, memory
//!   format and colour space once its pixels are in the memory, and what
//!   of the file the helper dropped to show it, and why ([`Dropped`]). The
//!   parent then seals the memory against every change and holds its
//!   length to the header ([`crate::client`]).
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
//! them (the Image Viewer model's `pipeline::Source` does). Its samples are
//! eight bits, or sixteen bits little-endian, its alpha straight, not
//! premultiplied -- GDK's memory formats of the same names.
//!
//! The reader of every message, [`read`], and of the request,
//! [`Request::read`], are total and pure: every input is a value that holds
//! to the bounds below or a [`Malformed`] that says why, never a panic
//! (both fuzzed in `read_picture_message`), and so is the reader of a
//! metadata block, [`orientation`], which takes none but the blocks
//! [`metadata`] writes. What a
//! message is checked against beyond itself -- the frame's size against
//! the request, its memory against its header -- is the client's
//! ([`crate::client`]).

use std::num::NonZeroU16;

use atomos_confinement::channel::Messages;
use atomos_metadata::Orientation;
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

/// The longest side of a picture the helper decodes, in pixels: a JPEG's
/// limit, and the research's (`image-editor.md` §4.2); it keeps every index
/// in a `usize`. A picture longer is refused before a pixel is allocated.
pub const LONGEST_SIDE: u32 = 65_535;

/// The most pixels of a picture the helper decodes: 2^28, a 268-megapixel
/// panorama, a gibibyte of eight-bit pixels. The helper's address space is
/// sized from it (decision 0247 §9), so it is the helper's bound, whichever
/// program asks; a request may bound its own decode lower
/// ([`Request::holding_at_most`]).
pub const MOST_PIXELS: u64 = 1 << 28;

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
pub const REQUEST_LENGTH: usize = 16;

/// The bytes of a frame's message.
pub const FRAME_LENGTH: usize = 30;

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

/// The message kinds, as their tag byte says them.
const METADATA: u8 = 1;
/// A frame.
const FRAME: u8 = 2;
/// A refusal.
const REFUSED: u8 = 3;

/// The size of the frame asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Size {
    /// The picture fitted into a box of this width and height, each 1 to
    /// `LONGEST_SIDE`, in the orientation it is shown in: as large as fits,
    /// its proportions kept, never larger than it is stored.
    Fitted {
        /// The box's width.
        width: u32,
        /// The box's height.
        height: u32,
    },
    /// The picture as large as it is stored.
    Whole,
}

/// A colour space a frame is in, each with the sRGB transfer function, as
/// the image editor's colour policy names them (the research's §7.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Space {
    /// sRGB (IEC 61966-2-1): its primaries and its transfer.
    Srgb,
    /// Display P3: the primaries of DCI-P3 with the white of D65, and
    /// sRGB's transfer.
    DisplayP3,
    /// The primaries of ITU-R BT.2020 with sRGB's transfer: the space a
    /// picture of any other profile is converted into, wide enough for
    /// every camera's and printer's, in sixteen bits.
    Rec2020,
}

impl Space {
    /// Every space, in the order of its code.
    pub const ALL: [Self; 3] = [Self::Srgb, Self::DisplayP3, Self::Rec2020];

    /// Its code in a message: 1 and up.
    #[must_use]
    pub fn code(self) -> u8 {
        match self {
            Self::Srgb => 1,
            Self::DisplayP3 => 2,
            Self::Rec2020 => 3,
        }
    }

    /// The space of a code, where it is one.
    #[must_use]
    pub fn of_code(code: u8) -> Option<Self> {
        Self::ALL.into_iter().find(|space| space.code() == code)
    }
}

/// The colour space a request asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Colour {
    /// The picture's own where it is sRGB or Display P3, its pixels as they
    /// are; [`Space::Rec2020`] for any other profile, its pixels converted:
    /// the space of a document's first layer (the research's §7.4).
    Native,
    /// This space, the pixels converted into it where the picture's is
    /// another: a layer added to a document of that space.
    Into(Space),
}

impl Colour {
    /// Its code in a request: nought for [`Colour::Native`], the space's
    /// code for [`Colour::Into`].
    #[must_use]
    pub fn code(self) -> u8 {
        match self {
            Self::Native => 0,
            Self::Into(space) => space.code(),
        }
    }

    /// The colour of a code, where it is one.
    #[must_use]
    pub fn of_code(code: u8) -> Option<Self> {
        if code == 0 {
            Some(Self::Native)
        } else {
            Space::of_code(code).map(Self::Into)
        }
    }
}

/// A request: the size and the colour space of the frame asked for, and
/// the most its decode may hold where the request bounds it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Request {
    size: Size,
    colour: Colour,
    most: Option<NonZeroU16>,
}

impl Request {
    /// The request for a frame fitted into a box of `width` by `height`,
    /// in `colour`.
    ///
    /// # Errors
    ///
    /// [`Malformed::Box`] for a side outside 1 to `LONGEST_SIDE`.
    pub fn fitted(width: u32, height: u32, colour: Colour) -> Result<Self, Malformed> {
        if side(width) && side(height) {
            Ok(Self {
                size: Size::Fitted { width, height },
                colour,
                most: None,
            })
        } else {
            Err(Malformed::Box { width, height })
        }
    }

    /// The request for the whole picture, in `colour`.
    #[must_use]
    pub fn whole(colour: Colour) -> Self {
        Self {
            size: Size::Whole,
            colour,
            most: None,
        }
    }

    /// The request, its decode bounded to `mebibytes` (attack-r30-1): the
    /// pixels decoded, their colours converted beside them and the frame
    /// together, which a picture past it is refused by
    /// ([`Refusal::TooManyPixels`]) before they are allocated. A request no
    /// person made -- a folder's thumbnail -- holds a picture to what that
    /// caller would hold, below the helper's own bound ([`MOST_PIXELS`]),
    /// which every other request keeps.
    #[must_use]
    pub fn holding_at_most(self, mebibytes: NonZeroU16) -> Self {
        Self {
            most: Some(mebibytes),
            ..self
        }
    }

    /// The size asked for.
    #[must_use]
    pub fn size(self) -> Size {
        self.size
    }

    /// The colour space asked for.
    #[must_use]
    pub fn colour(self) -> Colour {
        self.colour
    }

    /// The most bytes the decode may hold, where the request bounds it.
    #[must_use]
    pub fn most_bytes(self) -> Option<u64> {
        self.most.map(|mebibytes| u64::from(mebibytes.get()) << 20)
    }

    /// The request as the parent writes it: the magic, the kind -- 1 a box,
    /// 2 whole --, the colour's code, the most mebibytes its decode may
    /// hold in two bytes -- nought where it is unbounded below the helper's
    /// own bound --, and the box's width and height, nought for the whole
    /// picture.
    #[must_use]
    pub fn bytes(self) -> [u8; REQUEST_LENGTH] {
        let mut bytes = [0; REQUEST_LENGTH];
        bytes[..4].copy_from_slice(&MAGIC);
        let (kind, width, height) = match self.size {
            Size::Fitted { width, height } => (1, width, height),
            Size::Whole => (2, 0, 0),
        };
        bytes[4] = kind;
        bytes[5] = self.colour.code();
        bytes[6..8].copy_from_slice(&self.most.map_or(0, NonZeroU16::get).to_le_bytes());
        bytes[8..12].copy_from_slice(&width.to_le_bytes());
        bytes[12..].copy_from_slice(&height.to_le_bytes());
        bytes
    }

    /// A request as the helper reads it.
    ///
    /// # Errors
    ///
    /// [`Malformed::Length`] for other than [`REQUEST_LENGTH`] bytes,
    /// [`Malformed::Magic`], [`Malformed::Kind`], [`Malformed::Colour`], and
    /// [`Malformed::Box`] for a box outside the bounds, or one given with
    /// the whole picture.
    pub fn read(input: &[u8]) -> Result<Self, Malformed> {
        let bytes: &[u8; REQUEST_LENGTH] = input.try_into().map_err(|_| Malformed::Length {
            expected: REQUEST_LENGTH,
            length: input.len(),
        })?;
        if bytes[..4] != MAGIC {
            return Err(Malformed::Magic);
        }
        let colour = Colour::of_code(bytes[5]).ok_or(Malformed::Colour { code: bytes[5] })?;
        let most = NonZeroU16::new(u16::from_le_bytes([bytes[6], bytes[7]]));
        let width = word(bytes, 8);
        let height = word(bytes, 12);
        let request = match bytes[4] {
            1 => Self::fitted(width, height, colour),
            2 if width == 0 && height == 0 => Ok(Self::whole(colour)),
            2 => Err(Malformed::Box { width, height }),
            kind => Err(Malformed::Kind { kind }),
        }?;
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

/// How a frame's pixels lie in its memory: GDK's memory formats of the same
/// names, the alpha straight, sixteen-bit samples little-endian.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MemoryFormat {
    /// Grey, eight bits.
    G8,
    /// Grey and alpha, eight bits each.
    G8a8,
    /// Red, green and blue, eight bits each.
    R8g8b8,
    /// Red, green, blue and alpha, eight bits each.
    R8g8b8a8,
    /// Grey, sixteen bits.
    G16,
    /// Grey and alpha, sixteen bits each.
    G16a16,
    /// Red, green and blue, sixteen bits each.
    R16g16b16,
    /// Red, green, blue and alpha, sixteen bits each.
    R16g16b16a16,
}

impl MemoryFormat {
    /// Every format, in the order of its code.
    pub const ALL: [Self; 8] = [
        Self::G8,
        Self::G8a8,
        Self::R8g8b8,
        Self::R8g8b8a8,
        Self::G16,
        Self::G16a16,
        Self::R16g16b16,
        Self::R16g16b16a16,
    ];

    /// The format of `channels` samples of `sixteen` bits or eight.
    #[must_use]
    pub fn of(channels: usize, sixteen: bool) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|format| format.channels() == channels && format.sixteen_bits() == sixteen)
    }

    /// Its code in a message: 1 and up.
    #[must_use]
    pub fn code(self) -> u8 {
        match self {
            Self::G8 => 1,
            Self::G8a8 => 2,
            Self::R8g8b8 => 3,
            Self::R8g8b8a8 => 4,
            Self::G16 => 5,
            Self::G16a16 => 6,
            Self::R16g16b16 => 7,
            Self::R16g16b16a16 => 8,
        }
    }

    /// The format of a code, where it is one.
    #[must_use]
    pub fn of_code(code: u8) -> Option<Self> {
        Self::ALL.into_iter().find(|format| format.code() == code)
    }

    /// The samples of a pixel: one for grey, two with alpha, three for
    /// colour, four with alpha.
    #[must_use]
    pub fn channels(self) -> usize {
        match self {
            Self::G8 | Self::G16 => 1,
            Self::G8a8 | Self::G16a16 => 2,
            Self::R8g8b8 | Self::R16g16b16 => 3,
            Self::R8g8b8a8 | Self::R16g16b16a16 => 4,
        }
    }

    /// Whether a sample is sixteen bits, not eight.
    #[must_use]
    pub fn sixteen_bits(self) -> bool {
        matches!(
            self,
            Self::G16 | Self::G16a16 | Self::R16g16b16 | Self::R16g16b16a16
        )
    }

    /// Whether a pixel has alpha.
    #[must_use]
    pub fn has_alpha(self) -> bool {
        self.channels().is_multiple_of(2)
    }

    /// Whether a pixel is grey.
    #[must_use]
    pub fn grey(self) -> bool {
        self.channels() <= 2
    }

    /// The bytes of a pixel.
    #[must_use]
    pub fn pixel_bytes(self) -> usize {
        self.channels() * if self.sixteen_bits() { 2 } else { 1 }
    }
}

/// A frame's header: the picture as stored, and the frame's size, memory
/// format and colour space. A record: what [`read`] checks it by holds for
/// every header read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Header {
    /// The picture's format.
    pub format: Format,
    /// The width the picture is stored at, 1 to `LONGEST_SIDE`.
    pub stored_width: u32,
    /// The height it is stored at, 1 to `LONGEST_SIDE`; the two at most
    /// `MOST_PIXELS` together.
    pub stored_height: u32,
    /// The frame's width, 1 to the stored width.
    pub width: u32,
    /// The frame's height, 1 to the stored height.
    pub height: u32,
    /// The bytes from one row of the frame to the next: exactly a row's.
    pub stride: u32,
    /// How its pixels lie in its memory.
    pub memory: MemoryFormat,
    /// Its colour space.
    pub space: Space,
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

atomos_error::error! {
    /// What of a picture's file the helper dropped, showing the picture
    /// without it, and why: the owner's "detect and warn", said so that the
    /// program writes it to the journal (03-colouradopt3 (e)). A profile
    /// dropped is a picture shown in sRGB, as every viewer shows one without a
    /// profile.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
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
    /// The bytes of the frame's pixels: its stride times its height.
    #[must_use]
    pub fn length(&self) -> u64 {
        u64::from(self.stride) * u64::from(self.height)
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

atomos_error::error! {
    /// Why the helper made no frame, as it says it.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub enum Refusal {
        /// The picture's file could not be read.
        Unreadable,
        /// The file is longer than [`MAXIMUM_IMAGE_BYTES`].
        TooLarge,
        /// The file is no JPEG and no PNG, by its first bytes.
        Unsupported,
        /// The picture declares a side longer than [`LONGEST_SIDE`]: refused
        /// by its header, before a pixel is allocated.
        SideTooLong(Sides),
        /// The picture declares more pixels than [`MOST_PIXELS`], its decode
        /// needs more memory than the helper's bound of them gives it
        /// (decision 0247's amendment of 2026-12-23), or more than the
        /// request's own bound ([`Request::holding_at_most`]): its sides where
        /// its header was read, none where the decode stopped before.
        TooManyPixels(Option<Sides>),
        /// The decoder refused the picture.
        Corrupt,
        /// The picture's colours could not be converted into the space asked
        /// for.
        Colour,
        /// The frame's pixels could not be written into the memory its request
        /// brought.
        Memory,
    }
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unreadable => formatter.write_str("the picture's file could not be read"),
            Self::TooLarge => {
                formatter.write_str("the picture's file is longer than the helper reads")
            }
            Self::Unsupported => formatter.write_str("the file is no JPEG and no PNG"),
            Self::SideTooLong(..) => {
                formatter.write_str("the picture declares a side longer than the helper decodes")
            }
            Self::TooManyPixels(..) => formatter
                .write_str("the picture needs more memory to decode than the helper gives it"),
            Self::Corrupt => formatter.write_str("the decoder refused the picture"),
            Self::Colour => formatter.write_str("the picture's colours could not be converted"),
            Self::Memory => formatter.write_str("the frame could not be written into its memory"),
        }
    }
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
            | Self::Memory => None,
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
    /// [`Malformed::Refusal`] for a code that names none,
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
            code => Err(Malformed::Refusal { code }),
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
    /// The message as the helper writes it.
    #[must_use]
    pub fn bytes(&self) -> Vec<u8> {
        let mut bytes = MAGIC.to_vec();
        match self {
            Self::Metadata(block) => {
                bytes.push(METADATA);
                bytes.extend_from_slice(block);
            }
            Self::Frame(header) => {
                bytes.extend([
                    FRAME,
                    header.format.code(),
                    header.memory.code(),
                    header.space.code(),
                    u8::from(header.more_images),
                ]);
                for word in [
                    header.stored_width,
                    header.stored_height,
                    header.width,
                    header.height,
                    header.stride,
                ] {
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

atomos_error::error! {
    /// A request or a message that does not read.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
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
        /// A request's colour names no space.
        #[error("the request's colour {code} names no space")]
        Colour {
            /// The code.
            code: u8,
        },
        /// A box outside 1 to `LONGEST_SIDE` a side, or one beside the whole
        /// picture.
        #[error("a box of {width} by {height} pixels is outside the bounds of its request")]
        Box {
            /// Its width.
            width: u32,
            /// Its height.
            height: u32,
        },
        /// A frame's format, memory format, space or what it dropped names
        /// none.
        #[error("the frame's {field} {code} names none")]
        Code {
            /// Which: format, memory format, space or dropped part.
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
        /// A frame with a side of nought or larger than the picture's.
        #[error("a frame of {width} by {height} pixels does not fit its picture")]
        Frame {
            /// Its width.
            width: u32,
            /// Its height.
            height: u32,
        },
        /// A stride other than a row's bytes.
        #[error("a stride of {stride} bytes is not a row of {width} pixels")]
        Stride {
            /// The stride.
            stride: u32,
            /// The width.
            width: u32,
        },
        /// A refusal's code names none.
        #[error("the refusal's code {code} names none")]
        Refusal {
            /// The code.
            code: u8,
        },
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
/// [`Malformed::Flag`], [`Malformed::Stored`], [`Malformed::Frame`] and
/// [`Malformed::Stride`]; for a refusal, [`Malformed::Refusal`] and
/// [`Malformed::Sides`].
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
    let code = |field: &'static str, code: u8| Malformed::Code { field, code };
    let format = Format::of_code(input[5]).ok_or(code("format", input[5]))?;
    let memory = MemoryFormat::of_code(input[6]).ok_or(code("memory format", input[6]))?;
    let space = Space::of_code(input[7]).ok_or(code("space", input[7]))?;
    let more_images = match input[8] {
        0 => false,
        1 => true,
        flag => return Err(Malformed::Flag { flag }),
    };
    let [stored_width, stored_height, width, height, stride] =
        [9, 13, 17, 21, 25].map(|at| word(input, at));
    let dropped = Dropped::of_code(input[29]).ok_or(code("dropped part", input[29]))?;
    if !side(stored_width)
        || !side(stored_height)
        || u64::from(stored_width) * u64::from(stored_height) > MOST_PIXELS
    {
        return Err(Malformed::Stored {
            width: stored_width,
            height: stored_height,
        });
    }
    if !(1..=stored_width).contains(&width) || !(1..=stored_height).contains(&height) {
        return Err(Malformed::Frame { width, height });
    }
    // Both bounded now: a row of the longest side at eight bytes a pixel
    // is far inside a u64, and inside a u32.
    let row = u64::from(width) * memory.pixel_bytes() as u64;
    if u64::from(stride) != row {
        return Err(Malformed::Stride { stride, width });
    }
    Ok(Header {
        format,
        stored_width,
        stored_height,
        width,
        height,
        stride,
        memory,
        space,
        more_images,
        dropped,
    })
}

/// The size a picture stored at `width` by `height` is fitted to in a box
/// of `box_width` by `box_height`: its own where it fits, else as large as
/// fits with its proportions kept -- the side the box limits exactly the
/// box's, the other rounded to the nearest pixel and at least one. The
/// helper makes this size and the parent holds a frame to it, both by this
/// one function.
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
