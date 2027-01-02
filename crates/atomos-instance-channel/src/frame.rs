// SPDX-License-Identifier: Apache-2.0

//! A frame's header -- the format's name, the kind, the length -- and the
//! reading of its body's fields: the half of the wire format every message
//! shares.

use crate::MAGIC;
use crate::message::{
    CERTIFICATE, CREDENTIAL, CREDENTIAL_SECRET, ENCRYPTED_SECRET, LONGEST_CHAIN, NONCE,
    TPM_STRUCTURE,
};

/// The bytes of a frame's header: the format's name, the kind and the
/// body's length.
pub const HEADER: usize = MAGIC.len() + 1 + 2;

/// The bytes before a field of bytes: its length, big-endian.
const PREFIX: usize = 2;

/// Which way a frame travels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Direction {
    /// From the instance to its node's listener: a [`crate::Request`].
    Request,
    /// From the node back to the instance: an [`crate::Answer`].
    Answer,
}

/// A frame's kind: its byte after the format's name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Kind {
    /// [`crate::Enrolment`].
    Enrolment,
    /// [`crate::Proof`].
    Proof,
    /// [`crate::Challenge`].
    Challenge,
    /// [`crate::Issued`].
    Issued,
    /// [`crate::Refusal`].
    Refusal,
}

impl Kind {
    /// Every kind, in the order of their numbers.
    pub const ALL: [Self; 5] = [
        Self::Enrolment,
        Self::Proof,
        Self::Challenge,
        Self::Issued,
        Self::Refusal,
    ];

    /// The kind's number on the wire.
    #[must_use]
    pub const fn number(self) -> u8 {
        match self {
            Self::Enrolment => 1,
            Self::Proof => 2,
            Self::Challenge => 17,
            Self::Issued => 18,
            Self::Refusal => 19,
        }
    }

    /// The kind of a number, where it is one.
    #[must_use]
    pub fn of(number: u8) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| kind.number() == number)
    }

    /// Which way a frame of the kind travels.
    #[must_use]
    pub const fn direction(self) -> Direction {
        match self {
            Self::Enrolment | Self::Proof => Direction::Request,
            Self::Challenge | Self::Issued | Self::Refusal => Direction::Answer,
        }
    }

    /// The longest body a frame of the kind has: each field at its bound,
    /// with its length.
    #[must_use]
    pub const fn longest_body(self) -> usize {
        match self {
            Self::Enrolment => PREFIX + CERTIFICATE + PREFIX + TPM_STRUCTURE,
            Self::Proof => PREFIX + CREDENTIAL_SECRET + 5 * (PREFIX + TPM_STRUCTURE),
            Self::Challenge => PREFIX + CREDENTIAL + PREFIX + ENCRYPTED_SECRET + 2 * NONCE,
            Self::Issued => 1 + LONGEST_CHAIN * (PREFIX + CERTIFICATE),
            Self::Refusal => 1,
        }
    }
}

/// A frame's header, read and held to its kind's bound -- what a reader of
/// a stream reads first, to know how many bytes the body has before it
/// takes them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Header {
    /// The frame's kind.
    pub kind: Kind,
    /// The body's length, at most [`Kind::longest_body`].
    pub length: usize,
}

impl Header {
    /// The header of the frame whose first bytes are `bytes`, where it
    /// travels `way`.
    ///
    /// # Errors
    ///
    /// [`Error::Magic`] for bytes that do not begin with the format's
    /// name, [`Error::Kind`] for a number no kind has, [`Error::Direction`]
    /// for a kind that travels another way, [`Error::Length`] for a body
    /// longer than the kind's.
    pub fn read(bytes: [u8; HEADER], way: Direction) -> Result<Self, Error> {
        let (magic, rest) = bytes.split_at(MAGIC.len());
        let (&[kind, high, low], true) = (rest, magic == MAGIC) else {
            return Err(Error::Magic);
        };
        let kind = Kind::of(kind).ok_or(Error::Kind { number: kind })?;
        if kind.direction() != way {
            return Err(Error::Direction { kind, way });
        }
        let length = usize::from(u16::from_be_bytes([high, low]));
        if length > kind.longest_body() {
            return Err(Error::Length { kind, length });
        }
        Ok(Self { kind, length })
    }

    /// The header's bytes.
    pub(crate) fn encoded(kind: Kind, length: usize) -> [u8; HEADER] {
        // Every body is shorter than its kind's bound, and every bound is
        // below 2^16 (the test of the bounds), so the length always fits.
        let [high, low] = u16::try_from(length).unwrap_or(u16::MAX).to_be_bytes();
        let mut header = [0; HEADER];
        header[..MAGIC.len()].copy_from_slice(MAGIC);
        header[MAGIC.len()..].copy_from_slice(&[kind.number(), high, low]);
        header
    }
}

atomos_error::error! {
    /// Why a frame was refused.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub enum Error {
        /// Fewer bytes than its header, than its header says, or than its
        /// fields say.
        #[error("the frame ends before its header, its body or a field does")]
        Short,
        /// Bytes that do not begin with the format's name: no frame of this
        /// format, a former form of it among them (decision 0082).
        #[error("the bytes are no frame of the instance channel: they do not begin with its name")]
        Magic,
        /// A kind's number no kind has.
        #[error("no frame is of kind {number}")]
        Kind {
            /// The number the frame says.
            number: u8,
        },
        /// A kind that does not travel this way.
        #[error("a frame of kind {kind:?} is no {way:?}")]
        Direction {
            /// The frame's kind.
            kind: Kind,
            /// The way the reader reads.
            way: Direction,
        },
        /// A body longer than its kind's bound.
        #[error("a body of kind {kind:?} is at most {} bytes, and this one says {length}", kind.longest_body())]
        Length {
            /// The frame's kind.
            kind: Kind,
            /// The length the header says.
            length: usize,
        },
        /// A field of bytes empty or past its bound.
        #[error("the {field} is {length} bytes, outside 1 to {longest}")]
        Field {
            /// The field.
            field: &'static str,
            /// Its length as the frame says it.
            length: usize,
            /// Its bound.
            longest: usize,
        },
        /// A count of certificates outside 1 to [`LONGEST_CHAIN`].
        #[error("an answer carries 1 to {LONGEST_CHAIN} certificates, and this one says {count}")]
        Count {
            /// The count the frame says.
            count: u8,
        },
        /// A reason's number no reason has.
        #[error("no refusal is of reason {number}")]
        Reason {
            /// The number the frame says.
            number: u8,
        },
        /// Bytes after the last field.
        #[error("{count} bytes follow the frame's last field")]
        Trailing {
            /// How many.
            count: usize,
        },
    }
}

atomos_error::error! {
    /// A field of bytes made empty or longer than its bound.
    #[error("{length} bytes, outside 1 to {longest}")]
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub struct OutOfBounds {
        /// The bytes given.
        pub length: usize,
        /// The field's bound.
        pub longest: usize,
    }
}

/// A frame's body, read field by field.
pub(crate) struct Body<'b> {
    rest: &'b [u8],
}

impl<'b> Body<'b> {
    /// The body of the whole frame `input`, read the way `way`: its header
    /// checked, and its length equal to the bytes after the header.
    pub(crate) fn of(input: &'b [u8], way: Direction) -> Result<(Kind, Self), Error> {
        let (header, body) = input.split_first_chunk::<HEADER>().ok_or(Error::Short)?;
        let header = Header::read(*header, way)?;
        match body.len().cmp(&header.length) {
            std::cmp::Ordering::Less => Err(Error::Short),
            std::cmp::Ordering::Greater => Err(Error::Trailing {
                count: body.len() - header.length,
            }),
            std::cmp::Ordering::Equal => Ok((header.kind, Self { rest: body })),
        }
    }

    /// `count` bytes, as they are.
    fn take(&mut self, count: usize) -> Result<&'b [u8], Error> {
        let (taken, rest) = self.rest.split_at_checked(count).ok_or(Error::Short)?;
        self.rest = rest;
        Ok(taken)
    }

    /// `N` bytes, as they are.
    fn array<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        let (taken, rest) = self.rest.split_first_chunk::<N>().ok_or(Error::Short)?;
        self.rest = rest;
        Ok(*taken)
    }

    /// A field of bytes: its length, then 1 to `longest` bytes.
    pub(crate) fn octets(&mut self, field: &'static str, longest: usize) -> Result<Vec<u8>, Error> {
        let length = usize::from(u16::from_be_bytes(self.array()?));
        if length == 0 || length > longest {
            return Err(Error::Field {
                field,
                length,
                longest,
            });
        }
        Ok(self.take(length)?.to_vec())
    }

    /// A nonce: its bytes alone.
    pub(crate) fn nonce(&mut self) -> Result<[u8; NONCE], Error> {
        self.array()
    }

    /// One byte.
    pub(crate) fn byte(&mut self) -> Result<u8, Error> {
        self.array::<1>().map(|[byte]| byte)
    }

    /// The body read to its end.
    pub(crate) fn finished(self) -> Result<(), Error> {
        if self.rest.is_empty() {
            Ok(())
        } else {
            Err(Error::Trailing {
                count: self.rest.len(),
            })
        }
    }
}

/// A frame of `kind` being written.
pub(crate) struct Writing {
    kind: Kind,
    body: Vec<u8>,
}

impl Writing {
    /// A frame of `kind`, its body empty.
    pub(crate) fn of(kind: Kind) -> Self {
        Self {
            kind,
            body: Vec::new(),
        }
    }

    /// A field of bytes, already held to its bound.
    pub(crate) fn octets(mut self, bytes: &[u8]) -> Self {
        let [high, low] = u16::try_from(bytes.len()).unwrap_or(u16::MAX).to_be_bytes();
        self.body.extend_from_slice(&[high, low]);
        self.body.extend_from_slice(bytes);
        self
    }

    /// Bytes as they are: a nonce, a byte.
    pub(crate) fn raw(mut self, bytes: &[u8]) -> Self {
        self.body.extend_from_slice(bytes);
        self
    }

    /// The frame: its header, then its body.
    pub(crate) fn frame(self) -> Vec<u8> {
        let mut frame = Header::encoded(self.kind, self.body.len()).to_vec();
        frame.extend_from_slice(&self.body);
        frame
    }
}
