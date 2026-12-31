// SPDX-License-Identifier: Apache-2.0

//! RFB's messages as bytes, version 3.8 of RFC 6143: what a server sends a
//! client once both are initialised, read one whole message at a time by a
//! pure function over a byte slice ([`read`]) and written by its writer
//! ([`written`]), which a test's server and the fuzz target speak with; and
//! the few messages the [viewer](super::Screen) sends.
//!
//! A server sends only what its client asked for. The viewer asks for the
//! encodings Raw, `DesktopSize` and Cursor and for nothing else, so another
//! encoding, or a message type RFB does not define for a server, is
//! [`Malformed`]; so is a length past what any screen QEMU makes needs,
//! refused as soon as the length is read, before the bytes it announces
//! arrive, so that a stray length never has the viewer wait for gigabytes.
//! Every number on the wire is big-endian (RFC 6143 section 7); a pixel is
//! in the format the viewer sets ([`SET_PIXEL_FORMAT`]): four bytes, blue,
//! green, red, and one unused.
//!
//! Nothing here reads a socket.

use std::fmt;

/// The version both sides say first, twelve bytes (RFC 6143 section
/// 7.1.1): 3.8, the one the viewer speaks.
pub const VERSION: [u8; 12] = *b"RFB 003.008\n";

/// The security type None (section 7.2.1), the one the viewer takes: a
/// machine's VNC server listens on a socket of its own directory, which no
/// one else reaches.
pub const NONE: u8 = 1;

/// The encoding Raw (section 7.7.1): a rectangle's pixels, row by row.
pub const RAW: i32 = 0;

/// The pseudo-encoding `DesktopSize` (section 7.8.2): the frame's new size.
pub const DESKTOP_SIZE: i32 = -223;

/// The pseudo-encoding Cursor (section 7.8.1): the cursor's image and its
/// mask, the rectangle's place its hotspot.
pub const CURSOR: i32 = -239;

/// The encodings the viewer asks for, in its order of preference.
pub const ENCODINGS: [i32; 3] = [RAW, DESKTOP_SIZE, CURSOR];

/// The bytes of a pixel in the format the viewer sets.
pub const PIXEL_BYTES: usize = 4;

/// The longest side, in pixels, of a frame and of any rectangle: 8192 --
/// past the 5120 by 2160 at most that QEMU's VNC server serves
/// (`VNC_MAX_WIDTH` and `VNC_MAX_HEIGHT` of its `ui/vnc.h`), and the side a
/// screen's reference picture is bounded by ([`crate::screen`]).
pub const LARGEST_SIDE: u16 = 8192;

/// The most bytes of pixels and masks one update carries: a frame of the
/// largest size, four bytes a pixel, 256 MiB. QEMU's rectangles of one
/// update lie inside its frame and never overlap, and it sends a cursor in
/// an update of its own.
pub const LARGEST_UPDATE: usize = PIXEL_BYTES * 8192 * 8192;

/// The longest text a server sends -- a cut text, the reason of a refusal,
/// the desktop's name: 1 MiB. No test puts more on a machine's clipboard,
/// and a reason or a name is a line; the bound keeps a stray length from
/// having the viewer wait for, and keep, gigabytes.
pub const LONGEST_TEXT: usize = 1 << 20;

/// `SetPixelFormat` (RFC 6143 section 7.5.1) of the one format the viewer
/// reads: 32 bits a pixel, its depth 24, little-endian, true colour, each
/// channel's largest value 255, red shifted by 16, green by 8 and blue by
/// none -- so that a pixel's bytes are blue, green, red and one unused.
pub const SET_PIXEL_FORMAT: [u8; 20] = [
    0, // the message's type
    0, 0, 0,  // padding
    32, // bits a pixel
    24, // depth
    0,  // big-endian: no
    1,  // true colour: yes
    0, 255, // red's largest value
    0, 255, // green's
    0, 255, // blue's
    16,  // red's shift
    8,   // green's
    0,   // blue's
    0, 0, 0, // padding
];

/// `SetEncodings` (section 7.5.2) of [`ENCODINGS`]: the type, a byte of
/// padding, their count, and each, four bytes.
#[must_use]
pub fn set_encodings() -> Vec<u8> {
    let mut message = vec![2, 0];
    message.extend(
        u16::try_from(ENCODINGS.len())
            .unwrap_or(u16::MAX)
            .to_be_bytes(),
    );
    for encoding in ENCODINGS {
        message.extend(encoding.to_be_bytes());
    }
    message
}

/// `FramebufferUpdateRequest` (section 7.5.3) of the whole of a frame
/// `width` by `height`: for what changed alone where `incremental`, for
/// every pixel where not.
#[must_use]
pub fn update_request(incremental: bool, width: u16, height: u16) -> [u8; 10] {
    let width = width.to_be_bytes();
    let height = height.to_be_bytes();
    [
        3,
        u8::from(incremental),
        0,
        0,
        0,
        0,
        width[0],
        width[1],
        height[0],
        height[1],
    ]
}

/// A message a server sends, what it carries borrowed from the bytes it
/// was read from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Message<'a> {
    /// `FramebufferUpdate` (type 0): its rectangles, in order.
    Update(Vec<Rectangle<'a>>),
    /// `SetColourMapEntries` (type 1), which a server sends a client
    /// without true colour alone, and the viewer passes over.
    Colours {
        /// The number of the first colour it sets.
        first: u16,
        /// The colours, six bytes each: red, green and blue, two each.
        entries: &'a [u8],
    },
    /// `Bell` (type 2).
    Bell,
    /// `ServerCutText` (type 3): the text, in ISO 8859-1, as RFC 6143
    /// says.
    CutText(&'a [u8]),
}

/// A rectangle of an update.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rectangle<'a> {
    /// Its left column; a cursor's hotspot's column.
    pub x: u16,
    /// Its top row; a cursor's hotspot's row.
    pub y: u16,
    /// Its width, in pixels.
    pub width: u16,
    /// Its height, in pixels.
    pub height: u16,
    /// What it carries, by its encoding.
    pub content: Content<'a>,
}

/// What a rectangle carries, by its encoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Content<'a> {
    /// Raw ([`RAW`]): its pixels, row by row from its top left, four bytes
    /// each.
    Raw(&'a [u8]),
    /// `DesktopSize` ([`DESKTOP_SIZE`]): the frame's new size is the
    /// rectangle's; its place is not read (RFC 6143 section 7.8.2).
    DesktopSize,
    /// Cursor ([`CURSOR`]).
    Cursor {
        /// Its pixels, as [`Content::Raw`]'s.
        pixels: &'a [u8],
        /// Which of them it shows: a bit a pixel, the first the leftmost,
        /// each row in whole bytes.
        mask: &'a [u8],
    },
}

impl Content<'_> {
    /// Its encoding's number.
    #[must_use]
    pub const fn encoding(&self) -> i32 {
        match self {
            Self::Raw(_) => RAW,
            Self::DesktopSize => DESKTOP_SIZE,
            Self::Cursor { .. } => CURSOR,
        }
    }
}

impl Rectangle<'_> {
    /// The bytes it carries, held to its size: the number of them, where
    /// they are what a rectangle of its size and encoding carries.
    ///
    /// # Errors
    ///
    /// [`Malformed::Oversized`] for a side past [`LARGEST_SIDE`],
    /// [`Malformed::Length`] for bytes its size does not need; `index` is
    /// its place in its update, from 1.
    pub fn carried(&self, index: usize) -> Result<usize, Malformed> {
        let sized = sized(index, self.width, self.height, self.content.encoding())?;
        let (have, fits) = match self.content {
            Content::Raw(pixels) => (pixels.len(), pixels.len() == sized.pixels),
            Content::DesktopSize => (0, true),
            Content::Cursor { pixels, mask } => (
                pixels.len().saturating_add(mask.len()),
                pixels.len() == sized.pixels && mask.len() == sized.mask,
            ),
        };
        let wanted = sized.pixels + sized.mask;
        if fits {
            Ok(wanted)
        } else {
            Err(Malformed::Length {
                index,
                have,
                wanted,
            })
        }
    }
}

/// An encoding the viewer asks for, as a rectangle's head names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Encoding {
    /// [`RAW`].
    Raw,
    /// [`DESKTOP_SIZE`].
    DesktopSize,
    /// [`CURSOR`].
    Cursor,
}

/// What a rectangle's head says it carries: its encoding, and the bytes
/// of its pixels and of its mask.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Sized {
    /// Its encoding.
    encoding: Encoding,
    /// The bytes of its pixels.
    pixels: usize,
    /// The bytes of its mask, a cursor's.
    mask: usize,
}

/// What a rectangle of `width` by `height` in `encoding` carries.
///
/// # Errors
///
/// [`Malformed::Oversized`] for a side past [`LARGEST_SIDE`], refused
/// before the sides are multiplied, and [`Malformed::Encoding`] for an
/// encoding the viewer did not ask for; `index` is the rectangle's place.
fn sized(index: usize, width: u16, height: u16, encoding: i32) -> Result<Sized, Malformed> {
    if width > LARGEST_SIDE || height > LARGEST_SIDE {
        return Err(Malformed::Oversized {
            index,
            width,
            height,
        });
    }
    let (width, height) = (usize::from(width), usize::from(height));
    let pixels = width * height * PIXEL_BYTES;
    match encoding {
        RAW => Ok(Sized {
            encoding: Encoding::Raw,
            pixels,
            mask: 0,
        }),
        DESKTOP_SIZE => Ok(Sized {
            encoding: Encoding::DesktopSize,
            pixels: 0,
            mask: 0,
        }),
        CURSOR => Ok(Sized {
            encoding: Encoding::Cursor,
            pixels,
            mask: width.div_ceil(8) * height,
        }),
        encoding => Err(Malformed::Encoding { index, encoding }),
    }
}

/// The name of an encoding the viewer asks for, for a message.
const fn encoding_name(encoding: i32) -> &'static str {
    match encoding {
        RAW => "Raw",
        DESKTOP_SIZE => "DesktopSize",
        CURSOR => "Cursor",
        _ => "an encoding not asked for",
    }
}

/// What a server sent that no server the viewer asked may send, or what
/// the writer will not write because no reader would read it back.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Malformed {
    /// A message type RFB 3.8 does not define for a server.
    #[error("message type {kind}, which RFB 3.8 does not define for a server")]
    Kind {
        /// Its first byte.
        kind: u8,
    },
    /// An encoding the viewer did not ask for.
    #[error("rectangle {index} of an update in the encoding {encoding}, which was not asked for")]
    Encoding {
        /// The rectangle's place in its update, from 1.
        index: usize,
        /// Its encoding's number.
        encoding: i32,
    },
    /// A rectangle with a side past [`LARGEST_SIDE`].
    #[error(
        "rectangle {index} of an update is {width} by {height} pixels, past the largest side of \
         {LARGEST_SIDE}"
    )]
    Oversized {
        /// The rectangle's place in its update, from 1.
        index: usize,
        /// Its width.
        width: u16,
        /// Its height.
        height: u16,
    },
    /// An update whose pixels and masks pass [`LARGEST_UPDATE`].
    #[error("an update's pixels pass {LARGEST_UPDATE} bytes at its rectangle {index}")]
    Overfull {
        /// The rectangle that passes it, from 1.
        index: usize,
    },
    /// A text longer than [`LONGEST_TEXT`].
    #[error("a text of {length} bytes, past the longest of {LONGEST_TEXT}")]
    Text {
        /// Its length.
        length: usize,
    },
    /// A frame with a side past [`LARGEST_SIDE`].
    #[error("a frame of {width} by {height} pixels, past the largest side of {LARGEST_SIDE}")]
    Frame {
        /// Its width.
        width: u16,
        /// Its height.
        height: u16,
    },
    /// A Raw rectangle that does not lie wholly inside the frame.
    #[error(
        "rectangle {index} of an update, {width} by {height} at ({x}, {y}), lies outside the \
         frame of {frame_width} by {frame_height}"
    )]
    Outside {
        /// The rectangle's place in its update, from 1.
        index: usize,
        /// Its left column.
        x: u16,
        /// Its top row.
        y: u16,
        /// Its width.
        width: u16,
        /// Its height.
        height: u16,
        /// The frame's width.
        frame_width: usize,
        /// The frame's height.
        frame_height: usize,
    },
    /// A rectangle after an update's desktop size, which RFC 6143 section
    /// 7.8.2 sends as an update's last rectangle.
    #[error("rectangle {index} of an update follows its desktop size, which RFC 6143 puts last")]
    AfterResize {
        /// The rectangle's place in its update, from 1.
        index: usize,
    },
    /// A rectangle that carries other bytes than its size needs.
    #[error("rectangle {index} of an update holds {have} bytes, where its size needs {wanted}")]
    Length {
        /// The rectangle's place in its update, from 1.
        index: usize,
        /// The bytes it holds.
        have: usize,
        /// The bytes its size and encoding need.
        wanted: usize,
    },
    /// More rectangles than an update's count holds.
    #[error("{count} rectangles, past the 65,535 an update's count holds")]
    Rectangles {
        /// How many.
        count: usize,
    },
    /// Colours that are not six bytes each, or more than a count holds.
    #[error("{bytes} bytes of colours, which are not six bytes each of at most 65,535 colours")]
    Colours {
        /// How many bytes.
        bytes: usize,
    },
}

/// Where bytes that begin a message end before it does: so many of the
/// bytes of a part of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Short {
    /// The part they end in.
    pub part: Part,
    /// How many of its bytes there are.
    pub have: usize,
    /// How many it has.
    pub wanted: usize,
}

/// A part of a server's message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Part {
    /// The head of a message: its type and its fixed fields.
    Head {
        /// Its type.
        kind: u8,
    },
    /// The head of an update's rectangle: its place, size and encoding.
    RectangleHead {
        /// Its place in its update, from 1.
        index: usize,
        /// How many rectangles the update has.
        count: u16,
    },
    /// What an update's rectangle carries.
    Rectangle {
        /// Its place in its update, from 1.
        index: usize,
        /// How many rectangles the update has.
        count: u16,
        /// Its left column.
        x: u16,
        /// Its top row.
        y: u16,
        /// Its width.
        width: u16,
        /// Its height.
        height: u16,
        /// Its encoding.
        encoding: i32,
    },
    /// The colours of a `SetColourMapEntries`.
    Colours,
    /// The text of a `ServerCutText`.
    Text,
}

impl fmt::Display for Short {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{} of the {} bytes of {}",
            self.have, self.wanted, self.part
        )
    }
}

impl fmt::Display for Part {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::Head { kind } => write!(formatter, "the head of a {}", kind_name(kind)),
            Self::RectangleHead { index, count } => write!(
                formatter,
                "the head of rectangle {index} of {count} of a FramebufferUpdate"
            ),
            Self::Rectangle {
                index,
                count,
                x,
                y,
                width,
                height,
                encoding,
            } => write!(
                formatter,
                "rectangle {index} of {count} of a FramebufferUpdate, {} {width}x{height} at \
                 ({x}, {y})",
                encoding_name(encoding)
            ),
            Self::Colours => formatter.write_str("the colours of a SetColourMapEntries"),
            Self::Text => formatter.write_str("the text of a ServerCutText"),
        }
    }
}

/// The name of a server's message type, as RFC 6143 names it.
const fn kind_name(kind: u8) -> &'static str {
    match kind {
        0 => "FramebufferUpdate",
        1 => "SetColourMapEntries",
        2 => "Bell",
        3 => "ServerCutText",
        _ => "message of no type RFB 3.8 defines",
    }
}

/// The one whole message `bytes` begin with, and how many of them it
/// takes; none where they end before it does, and more are to come.
///
/// # Errors
///
/// [`Malformed`] for what no server the viewer asked may send: another
/// type or encoding, a side, an update or a text past its bound -- each
/// refused as soon as the field that says it is read.
pub fn read(bytes: &[u8]) -> Result<Option<(Message<'_>, usize)>, Malformed> {
    Ok(match parsed(bytes)? {
        Some(Parsed::Whole(message, length)) => Some((message, length)),
        Some(Parsed::Short(_)) | None => None,
    })
}

/// Where `bytes`, the beginning of a message, end before it does; none
/// where they are empty, hold a whole message first, or are malformed.
#[must_use]
pub fn short(bytes: &[u8]) -> Option<Short> {
    match parsed(bytes) {
        Ok(Some(Parsed::Short(short))) => Some(short),
        Ok(Some(Parsed::Whole(..)) | None) | Err(_) => None,
    }
}

/// What bytes begin with: a whole message and its length, or where they
/// end before it does.
enum Parsed<'a> {
    /// A whole message, and the bytes it takes.
    Whole(Message<'a>, usize),
    /// Where the bytes end.
    Short(Short),
}

/// Bytes read from the first on, each number big-endian.
struct Reader<'a> {
    /// The bytes.
    bytes: &'a [u8],
    /// Where the next read begins.
    at: usize,
}

impl<'a> Reader<'a> {
    /// The next `count` bytes; none where fewer are left.
    fn take(&mut self, count: usize) -> Option<&'a [u8]> {
        let taken = self.bytes.get(self.at..)?.get(..count)?;
        self.at += count;
        Some(taken)
    }

    /// The next `N` bytes; none where fewer are left.
    fn array<const N: usize>(&mut self) -> Option<[u8; N]> {
        let taken = *self.bytes.get(self.at..)?.first_chunk::<N>()?;
        self.at += N;
        Some(taken)
    }

    /// The next byte.
    fn u8(&mut self) -> Option<u8> {
        self.array().map(u8::from_be_bytes)
    }

    /// The next sixteen-bit number.
    fn u16(&mut self) -> Option<u16> {
        self.array().map(u16::from_be_bytes)
    }

    /// The next thirty-two-bit number.
    fn u32(&mut self) -> Option<u32> {
        self.array().map(u32::from_be_bytes)
    }

    /// The next signed thirty-two-bit number.
    fn i32(&mut self) -> Option<i32> {
        self.array().map(i32::from_be_bytes)
    }

    /// How many bytes there are from `start` on.
    fn after(&self, start: usize) -> usize {
        self.bytes.len().saturating_sub(start)
    }

    /// Where the bytes end in `part`, which begins at `start` and has
    /// `wanted` bytes.
    fn short(&self, part: Part, start: usize, wanted: usize) -> Parsed<'a> {
        Parsed::Short(Short {
            part,
            have: self.after(start),
            wanted,
        })
    }
}

/// What `bytes` begin with; none where they are empty.
fn parsed(bytes: &[u8]) -> Result<Option<Parsed<'_>>, Malformed> {
    let mut reader = Reader { bytes, at: 0 };
    let Some(kind) = reader.u8() else {
        return Ok(None);
    };
    let parsed = match kind {
        0 => update(&mut reader)?,
        1 => colours(&mut reader),
        2 => Parsed::Whole(Message::Bell, reader.at),
        3 => cut_text(&mut reader)?,
        kind => return Err(Malformed::Kind { kind }),
    };
    Ok(Some(parsed))
}

/// A `FramebufferUpdate`, its type read.
fn update<'a>(reader: &mut Reader<'a>) -> Result<Parsed<'a>, Malformed> {
    let (Some(_padding), Some(count)) = (reader.u8(), reader.u16()) else {
        return Ok(reader.short(Part::Head { kind: 0 }, 0, 4));
    };
    // Room for as many rectangles as the bytes there are can head, so that
    // a count alone reserves nothing.
    let mut rectangles = Vec::with_capacity(usize::from(count).min(reader.after(reader.at) / 12));
    let mut carried = 0_usize;
    for index in 1..=usize::from(count) {
        let start = reader.at;
        let (Some(x), Some(y), Some(width), Some(height), Some(encoding)) = (
            reader.u16(),
            reader.u16(),
            reader.u16(),
            reader.u16(),
            reader.i32(),
        ) else {
            return Ok(reader.short(Part::RectangleHead { index, count }, start, 12));
        };
        let sized = sized(index, width, height, encoding)?;
        let wanted = sized.pixels + sized.mask;
        carried += wanted;
        if carried > LARGEST_UPDATE {
            return Err(Malformed::Overfull { index });
        }
        let start = reader.at;
        let Some(data) = reader.take(wanted) else {
            let part = Part::Rectangle {
                index,
                count,
                x,
                y,
                width,
                height,
                encoding,
            };
            return Ok(reader.short(part, start, wanted));
        };
        let content = match sized.encoding {
            Encoding::Raw => Content::Raw(data),
            Encoding::DesktopSize => Content::DesktopSize,
            Encoding::Cursor => {
                let (pixels, mask) = data.split_at_checked(sized.pixels).unwrap_or((data, &[]));
                Content::Cursor { pixels, mask }
            }
        };
        rectangles.push(Rectangle {
            x,
            y,
            width,
            height,
            content,
        });
    }
    Ok(Parsed::Whole(Message::Update(rectangles), reader.at))
}

/// A `SetColourMapEntries`, its type read.
fn colours<'a>(reader: &mut Reader<'a>) -> Parsed<'a> {
    let (Some(_padding), Some(first), Some(count)) = (reader.u8(), reader.u16(), reader.u16())
    else {
        return reader.short(Part::Head { kind: 1 }, 0, 6);
    };
    let start = reader.at;
    let wanted = usize::from(count) * 6;
    match reader.take(wanted) {
        Some(entries) => Parsed::Whole(Message::Colours { first, entries }, reader.at),
        None => reader.short(Part::Colours, start, wanted),
    }
}

/// A `ServerCutText`, its type read.
fn cut_text<'a>(reader: &mut Reader<'a>) -> Result<Parsed<'a>, Malformed> {
    let (Some(_padding), Some(length)) = (reader.array::<3>(), reader.u32()) else {
        return Ok(reader.short(Part::Head { kind: 3 }, 0, 8));
    };
    let length = usize::try_from(length).unwrap_or(usize::MAX);
    if length > LONGEST_TEXT {
        return Err(Malformed::Text { length });
    }
    let start = reader.at;
    Ok(match reader.take(length) {
        Some(text) => Parsed::Whole(Message::CutText(text), reader.at),
        None => reader.short(Part::Text, start, length),
    })
}

/// `message` as a server writes it, every padding byte zero: what [`read`]
/// reads back as `message`, taking all of it.
///
/// # Errors
///
/// [`Malformed`] for a message no reader would read back: more rectangles
/// or colours than their count holds, a rectangle whose bytes are not what
/// its size and encoding need, and a side, an update or a text past its
/// bound.
pub fn written(message: &Message<'_>) -> Result<Vec<u8>, Malformed> {
    match message {
        Message::Update(rectangles) => {
            let count = u16::try_from(rectangles.len()).map_err(|_| Malformed::Rectangles {
                count: rectangles.len(),
            })?;
            let mut carried = 0_usize;
            for (index, rectangle) in (1..).zip(rectangles) {
                carried += rectangle.carried(index)?;
                if carried > LARGEST_UPDATE {
                    return Err(Malformed::Overfull { index });
                }
            }
            let mut bytes = Vec::with_capacity(4 + 12 * rectangles.len() + carried);
            bytes.extend([0, 0]);
            bytes.extend(count.to_be_bytes());
            for rectangle in rectangles {
                for field in [rectangle.x, rectangle.y, rectangle.width, rectangle.height] {
                    bytes.extend(field.to_be_bytes());
                }
                bytes.extend(rectangle.content.encoding().to_be_bytes());
                match rectangle.content {
                    Content::Raw(pixels) => bytes.extend_from_slice(pixels),
                    Content::DesktopSize => {}
                    Content::Cursor { pixels, mask } => {
                        bytes.extend_from_slice(pixels);
                        bytes.extend_from_slice(mask);
                    }
                }
            }
            Ok(bytes)
        }
        Message::Colours { first, entries } => {
            let count = u16::try_from(entries.len() / 6)
                .ok()
                .filter(|_| entries.len() % 6 == 0)
                .ok_or(Malformed::Colours {
                    bytes: entries.len(),
                })?;
            let mut bytes = vec![1, 0];
            bytes.extend(first.to_be_bytes());
            bytes.extend(count.to_be_bytes());
            bytes.extend_from_slice(entries);
            Ok(bytes)
        }
        Message::Bell => Ok(vec![2]),
        Message::CutText(text) => {
            let length = u32::try_from(text.len())
                .ok()
                .filter(|_| text.len() <= LONGEST_TEXT)
                .ok_or(Malformed::Text { length: text.len() })?;
            let mut bytes = vec![3, 0, 0, 0];
            bytes.extend(length.to_be_bytes());
            bytes.extend_from_slice(text);
            Ok(bytes)
        }
    }
}
