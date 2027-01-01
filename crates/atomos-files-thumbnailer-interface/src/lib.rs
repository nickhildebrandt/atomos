// SPDX-License-Identifier: Apache-2.0

//! The protocol Files and its thumbnailer speak (decision 0139): the
//! request Files's model writes, the answer the confined helper
//! `atomos-files-thumbnailer` writes back, their bounds, and the readers
//! of both -- held once, so that the helper links nothing of Files's model
//! and the two cannot write the bytes two ways (CONTRIBUTING §5d rule 4).
//! The parent's side, which files get a thumbnail and the helper started,
//! asked, waited for and ended, is the model's (`atomos_files_model`'s
//! `thumbnail`).
//!
//! ```
//! use atomos_files_thumbnailer_interface::{Answer, Refusal, Request, read};
//!
//! // Files asks for a thumbnail of 256 pixels; the helper reads the
//! // request back, and its refusal is read as Files reads an answer.
//! let request = Request::new(256).expect("a size in bounds");
//! assert_eq!(Request::read(&request.bytes()), Ok(request));
//! let refused = Answer::Refused(Refusal::Corrupt).bytes();
//! assert_eq!(read(&refused), Ok(Answer::Refused(Refusal::Corrupt)));
//! ```
//!
//! # The protocol
//!
//! The helper is handed three descriptors: **0** the image, opened
//! read-only by Files; **1** its end of a stream socket, the channel;
//! **2** Files's standard error, where a helper that could not confine
//! itself says why. On the channel:
//!
//! - **the request**, Files's: [`MAGIC`], then the size asked for -- the
//!   longest side in pixels, 1 to [`MAXIMUM_SIZE`] -- as a little-endian
//!   `u32` ([`Request`], [`REQUEST_LENGTH`] bytes);
//! - **the answer**, the helper's: [`MAGIC`], a status byte, and for a
//!   thumbnail made (status 0) its width, height and stride as
//!   little-endian `u32`s and its rows of pixels, `stride` bytes each; for
//!   a refusal, its code and nothing more ([`Answer`], [`Refusal`]). The
//!   pixels are RGBA, eight bits each, their alpha **straight, not
//!   premultiplied** -- what the decoders give, and GDK's
//!   `MemoryFormat::R8g8b8a8`, which a texture is made of as they are;
//! - the helper then waits on its channel; Files ends it.
//!
//! Neither side trusts a length the other wrote: a width, a height and a
//! stride are each bounded before they are multiplied, the answer is at
//! most [`MAXIMUM_ANSWER_LENGTH`] bytes, and its reader, [`read`], is total
//! -- every input is an answer or a [`Malformed`] that says why, never a
//! panic (fuzzed as `read_thumbnail`).

#![forbid(unsafe_code)]

use std::fmt;

/// The bytes both a request and an answer begin with.
pub const MAGIC: [u8; 4] = *b"ATMT";

/// The longest side of a thumbnail, in pixels: the freedesktop thumbnail
/// specification's largest size, *xx-large*.
pub const MAXIMUM_SIZE: u32 = 1024;

/// The bytes of an image the thumbnailer reads at most: an image longer is
/// refused, unread beyond them.
pub const MAXIMUM_IMAGE_BYTES: u64 = 64 << 20;

/// The pixels of an image the thumbnailer decodes at most, as the image
/// declares them: an image of more is refused before its pixels are
/// allocated. 2^27 is a camera's 134 megapixels -- 16384 by 8192 -- and at
/// most 512 MiB decoded.
pub const MAXIMUM_PIXELS: u64 = 1 << 27;

/// The bytes of a request.
pub const REQUEST_LENGTH: usize = 8;

/// The bytes of an answer's header: the magic and the status.
pub const HEADER_LENGTH: usize = 5;

/// The bytes of a thumbnail's header: the magic, the status, its width,
/// height and stride.
pub const MADE_HEADER_LENGTH: usize = 17;

/// The bytes of the longest answer: a thumbnail of the largest size, each
/// of its rows the longest stride.
pub const MAXIMUM_ANSWER_LENGTH: usize = MADE_HEADER_LENGTH + MAXIMUM_STRIDE * MAXIMUM_SIDE;

/// The longest stride, in bytes: a row of the largest size, four bytes a
/// pixel.
const MAXIMUM_STRIDE: usize = 4 * MAXIMUM_SIDE;

/// [`MAXIMUM_SIZE`] as a count.
const MAXIMUM_SIDE: usize = 1024;

/// The bytes of a pixel.
const PIXEL_BYTES: u32 = 4;

/// A thumbnail: its rows of RGBA pixels, straight alpha, eight bits each.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Thumbnail {
    /// Its width in pixels, 1 to [`MAXIMUM_SIZE`].
    pub width: u32,
    /// Its height in pixels, 1 to [`MAXIMUM_SIZE`].
    pub height: u32,
    /// The bytes from one row to the next: at least four a pixel.
    pub stride: u32,
    /// Its rows, `stride` bytes each, `height` of them.
    pub pixels: Vec<u8>,
}

/// Why the thumbnailer made no thumbnail, as it says it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Refusal {
    /// The request was not one: Files and the helper do not speak alike.
    Request,
    /// The image could not be read.
    Unreadable,
    /// The image is longer than [`MAXIMUM_IMAGE_BYTES`].
    TooLarge,
    /// The image is no PNG and no JPEG, by its first bytes.
    Unsupported,
    /// The image declares more than [`MAXIMUM_PIXELS`].
    TooManyPixels,
    /// The decoder refused the image.
    Corrupt,
}

impl Refusal {
    /// Every refusal, in the order of its code.
    pub const ALL: [Self; 6] = [
        Self::Request,
        Self::Unreadable,
        Self::TooLarge,
        Self::Unsupported,
        Self::TooManyPixels,
        Self::Corrupt,
    ];

    /// Its status byte in an answer: 1 and up, 0 being a thumbnail made.
    #[must_use]
    pub fn code(self) -> u8 {
        match self {
            Self::Request => 1,
            Self::Unreadable => 2,
            Self::TooLarge => 3,
            Self::Unsupported => 4,
            Self::TooManyPixels => 5,
            Self::Corrupt => 6,
        }
    }

    /// The refusal of a status byte, where it is one.
    #[must_use]
    pub fn of_code(code: u8) -> Option<Self> {
        Self::ALL.into_iter().find(|refusal| refusal.code() == code)
    }
}

/// What the thumbnailer says it refused.
impl fmt::Display for Refusal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Request => "the request was not one",
            Self::Unreadable => "the image could not be read",
            Self::TooLarge => "the image is longer than the thumbnailer reads",
            Self::Unsupported => "the image is no PNG and no JPEG",
            Self::TooManyPixels => "the image declares more pixels than the thumbnailer decodes",
            Self::Corrupt => "the decoder refused the image",
        })
    }
}

/// The thumbnailer's answer.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Answer {
    /// The thumbnail.
    Made(Thumbnail),
    /// No thumbnail, and why.
    Refused(Refusal),
}

impl Answer {
    /// The answer as the helper writes it on its channel.
    #[must_use]
    pub fn bytes(&self) -> Vec<u8> {
        let mut bytes = MAGIC.to_vec();
        match self {
            Self::Made(thumbnail) => {
                bytes.push(0);
                for word in [thumbnail.width, thumbnail.height, thumbnail.stride] {
                    bytes.extend_from_slice(&word.to_le_bytes());
                }
                bytes.extend_from_slice(&thumbnail.pixels);
            }
            Self::Refused(refusal) => bytes.push(refusal.code()),
        }
        bytes
    }
}

atomos_error::error! {
    /// A request or an answer that does not read.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Malformed {
        /// It does not begin with [`MAGIC`].
        #[error("it does not begin with the thumbnailer's magic")]
        Magic,
        /// Its status is no thumbnail and no refusal.
        #[error("its status {status} is no thumbnail and no refusal")]
        Status {
            /// The status byte.
            status: u8,
        },
        /// A size asked for outside 1 to [`MAXIMUM_SIZE`].
        #[error("the size {size} is outside 1 to 1024 pixels")]
        Size {
            /// The size.
            size: u32,
        },
        /// A thumbnail's width or height outside 1 to [`MAXIMUM_SIZE`].
        #[error("a thumbnail of {width} by {height} pixels is outside 1 to 1024 a side")]
        Dimensions {
            /// Its width.
            width: u32,
            /// Its height.
            height: u32,
        },
        /// A thumbnail larger than the size asked for.
        #[error("a thumbnail of {width} by {height} pixels is larger than the {size} asked for")]
        Larger {
            /// Its width.
            width: u32,
            /// Its height.
            height: u32,
            /// The size asked for.
            size: u32,
        },
        /// A stride shorter than a row of the width or longer than the longest.
        #[error("a stride of {stride} bytes does not fit a row of {width} pixels")]
        Stride {
            /// The stride.
            stride: u32,
            /// The width.
            width: u32,
        },
        /// Fewer or more bytes than its header says.
        #[error("it is {length} bytes long, and its header says {expected}")]
        Length {
            /// What its header says, or the least a header needs where there
            /// is not one yet.
            expected: usize,
            /// Its length.
            length: usize,
        },
    }
}

/// A request: the size asked for, 1 to [`MAXIMUM_SIZE`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Request {
    size: u32,
}

impl Request {
    /// The request for a thumbnail whose longest side is `size` pixels.
    ///
    /// # Errors
    ///
    /// [`Malformed::Size`] outside 1 to [`MAXIMUM_SIZE`].
    pub fn new(size: u32) -> Result<Self, Malformed> {
        if (1..=MAXIMUM_SIZE).contains(&size) {
            Ok(Self { size })
        } else {
            Err(Malformed::Size { size })
        }
    }

    /// The size asked for.
    #[must_use]
    pub fn size(self) -> u32 {
        self.size
    }

    /// The request as Files writes it.
    #[must_use]
    pub fn bytes(self) -> [u8; REQUEST_LENGTH] {
        let mut bytes = [0; REQUEST_LENGTH];
        bytes[..4].copy_from_slice(&MAGIC);
        bytes[4..].copy_from_slice(&self.size.to_le_bytes());
        bytes
    }

    /// A request as the helper reads it.
    ///
    /// # Errors
    ///
    /// [`Malformed::Length`] for other than [`REQUEST_LENGTH`] bytes,
    /// [`Malformed::Magic`], [`Malformed::Size`].
    pub fn read(input: &[u8]) -> Result<Self, Malformed> {
        let bytes: [u8; REQUEST_LENGTH] = input.try_into().map_err(|_| Malformed::Length {
            expected: REQUEST_LENGTH,
            length: input.len(),
        })?;
        let (magic, size) = bytes.split_at(4);
        if magic != MAGIC {
            return Err(Malformed::Magic);
        }
        Self::new(u32::from_le_bytes(word(size)))
    }
}

/// Four bytes as a `u32`'s, from a slice the caller cut four long.
fn word(bytes: &[u8]) -> [u8; 4] {
    let mut word = [0; 4];
    word.copy_from_slice(bytes);
    word
}

/// The length of the answer `prefix` begins: `None` where it is too short
/// to say. A prefix may be the whole answer or more.
///
/// # Errors
///
/// [`Malformed::Magic`], [`Malformed::Status`], [`Malformed::Dimensions`]
/// and [`Malformed::Stride`], as soon as the bytes that say them are there.
pub fn answer_length(prefix: &[u8]) -> Result<Option<usize>, Malformed> {
    let magic = prefix.len().min(MAGIC.len());
    if prefix[..magic] != MAGIC[..magic] {
        return Err(Malformed::Magic);
    }
    let Some(&status) = prefix.get(MAGIC.len()) else {
        return Ok(None);
    };
    if status != 0 {
        return Refusal::of_code(status)
            .map(|_| Some(HEADER_LENGTH))
            .ok_or(Malformed::Status { status });
    }
    let Some(header) = prefix.get(HEADER_LENGTH..MADE_HEADER_LENGTH) else {
        return Ok(None);
    };
    let width = u32::from_le_bytes(word(&header[..4]));
    let height = u32::from_le_bytes(word(&header[4..8]));
    let stride = u32::from_le_bytes(word(&header[8..]));
    if !(1..=MAXIMUM_SIZE).contains(&width) || !(1..=MAXIMUM_SIZE).contains(&height) {
        return Err(Malformed::Dimensions { width, height });
    }
    // Both bounded now, and so is their product.
    let row = width * PIXEL_BYTES;
    if stride < row || stride > MAXIMUM_SIZE * PIXEL_BYTES {
        return Err(Malformed::Stride { stride, width });
    }
    let rows = usize::try_from(u64::from(stride) * u64::from(height)).unwrap_or(usize::MAX);
    Ok(Some(MADE_HEADER_LENGTH + rows))
}

/// An answer as Files reads it, whole.
///
/// # Errors
///
/// Any of [`answer_length`]'s, and [`Malformed::Length`] where the input is
/// shorter or longer than its header says.
pub fn read(input: &[u8]) -> Result<Answer, Malformed> {
    let expected = answer_length(input)?.unwrap_or(if input.len() < HEADER_LENGTH {
        HEADER_LENGTH
    } else {
        MADE_HEADER_LENGTH
    });
    if input.len() != expected {
        return Err(Malformed::Length {
            expected,
            length: input.len(),
        });
    }
    match Refusal::of_code(input[MAGIC.len()]) {
        Some(refusal) => Ok(Answer::Refused(refusal)),
        None => Ok(Answer::Made(Thumbnail {
            width: u32::from_le_bytes(word(&input[5..9])),
            height: u32::from_le_bytes(word(&input[9..13])),
            stride: u32::from_le_bytes(word(&input[13..17])),
            pixels: input[MADE_HEADER_LENGTH..].to_vec(),
        })),
    }
}
