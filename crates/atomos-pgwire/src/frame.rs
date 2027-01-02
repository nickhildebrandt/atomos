// SPDX-License-Identifier: Apache-2.0

//! A message's frame on the wire, after the startup packet: one type byte,
//! a four-byte length that counts itself and the body but not the type, and
//! the body (PostgreSQL's protocol, "Message Formats").
//!
//! [`next`] cuts the first whole message off a stream's bytes, or says how
//! long it is while it still arrives, or that its header has not. It reads
//! the five bytes of the header and nothing of the body: what a message
//! says is [`crate::frontend`]'s and [`crate::backend`]'s.

/// The bytes before a message's body: its type and its length.
pub const HEADER: usize = 5;

/// The longest body PostgreSQL itself takes or sends: one byte short of a
/// gibibyte (`MaxAllocSize`). A reader handed a smaller bound refuses what
/// exceeds it before it buffers any of it.
pub const LONGEST: usize = 0x3FFF_FFFF;

/// One whole message: its type byte and its body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Frame<'a> {
    /// The type byte, `b'Q'` for a simple query.
    pub tag: u8,
    /// The body, without the type byte and the length.
    pub body: &'a [u8],
}

impl Frame<'_> {
    /// How many bytes of the stream the message takes, its header included.
    #[must_use]
    pub fn size(&self) -> usize {
        HEADER + self.body.len()
    }
}

atomos_error::error! {
    /// Why a stream was refused.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Error {
        /// The length was below four, the bytes of the length itself.
        #[error("a message's length is {0}, and it counts at least its own four bytes")]
        Short(u32),
        /// The body was longer than the reader's bound.
        #[error("a message's body is {length} bytes long, and at most {limit} are taken")]
        Long {
            /// The body's length as the header says it.
            length: usize,
            /// The reader's bound.
            limit: usize,
        },
    }
}

/// What the first message of a stream's bytes is so far.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Next<'a> {
    /// Fewer bytes than a header: how long it is is not known yet.
    Headerless,
    /// Its header is there and its body is not all there: the message
    /// takes `size` bytes of the stream, its header included.
    Arriving {
        /// Its size, the header included.
        size: usize,
    },
    /// The whole message.
    Whole(Frame<'a>),
}

/// The first message of `bytes`, so far as the stream has delivered it. A
/// body longer than `limit` -- at most [`LONGEST`] -- is refused as soon as
/// its header is there, before any of it need be held.
///
/// # Errors
///
/// [`Error::Short`] for a length below its own four bytes, and
/// [`Error::Long`] for a body longer than the bound.
pub fn next(bytes: &[u8], limit: usize) -> Result<Next<'_>, Error> {
    let Some(&[tag, a, b, c, d]) = bytes.get(..HEADER) else {
        return Ok(Next::Headerless);
    };
    let length = u32::from_be_bytes([a, b, c, d]);
    let Some(body) = length.checked_sub(4) else {
        return Err(Error::Short(length));
    };
    let body = body as usize;
    let limit = limit.min(LONGEST);
    if body > limit {
        return Err(Error::Long {
            length: body,
            limit,
        });
    }
    let size = HEADER + body;
    Ok(bytes
        .get(HEADER..size)
        .map_or(Next::Arriving { size }, |body| {
            Next::Whole(Frame { tag, body })
        }))
}

/// A message written: its type byte, its length and `body`.
///
/// # Panics
///
/// Where `body` is longer than [`LONGEST`]: every caller writes a body it
/// read under that bound or made of a few names.
#[must_use]
pub fn write(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut written = Vec::with_capacity(HEADER + body.len());
    written.push(tag);
    written.extend_from_slice(&length(body.len()).to_be_bytes());
    written.extend_from_slice(body);
    written
}

/// A body's length as its header says it, the four bytes of the length
/// counted.
pub(crate) fn length(body: usize) -> u32 {
    assert!(
        body <= LONGEST,
        "a message's body is at most LONGEST bytes, and every writer is handed one read under that bound"
    );
    u32::try_from(body + 4).unwrap_or(u32::MAX)
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{any, proptest};

    use super::{Error, Frame, HEADER, LONGEST, Next, next, write};

    #[test]
    fn a_whole_message_is_cut_off_the_stream() {
        let mut stream = write(b'Q', b"SELECT 1\0");
        stream.extend_from_slice(b"Z\0\0");
        let Next::Whole(frame) = next(&stream, LONGEST).unwrap() else {
            panic!("a whole message");
        };
        assert_eq!(
            frame,
            Frame {
                tag: b'Q',
                body: b"SELECT 1\0"
            }
        );
        assert_eq!(frame.size(), HEADER + 9);
    }

    #[test]
    fn a_partial_message_asks_for_more() {
        let stream = write(b'Q', b"SELECT 1\0");
        assert_eq!(next(&stream[..3], LONGEST), Ok(Next::Headerless));
        assert_eq!(
            next(&stream[..HEADER + 2], LONGEST),
            Ok(Next::Arriving { size: HEADER + 9 })
        );
    }

    /// Boundary values of the header (the protocol's "Message Formats":
    /// the length counts itself and the body, not the type): the size is
    /// known from the fifth byte on, before any of the body, and is the
    /// whole message's; at the bound it is taken, one past it refused.
    #[test]
    fn a_message_s_size_is_known_from_its_header_alone() {
        let stream = write(b'B', &[7; 300]);
        assert_eq!(next(&stream[..HEADER - 1], LONGEST), Ok(Next::Headerless));
        assert_eq!(
            next(&stream[..HEADER], LONGEST),
            Ok(Next::Arriving { size: HEADER + 300 })
        );
        assert_eq!(
            next(&stream[..HEADER], 300),
            Ok(Next::Arriving { size: HEADER + 300 })
        );
        assert_eq!(
            next(&stream[..HEADER], 299),
            Err(Error::Long {
                length: 300,
                limit: 299
            })
        );
        assert_eq!(next(b"S\0\0\0\x03", LONGEST), Err(Error::Short(3)));
    }

    #[test]
    fn a_length_below_its_own_bytes_is_refused() {
        assert_eq!(next(b"S\0\0\0\x03", LONGEST), Err(Error::Short(3)));
    }

    #[test]
    fn a_body_over_the_bound_is_refused_before_it_arrives() {
        assert_eq!(
            next(b"D\0\0\x01\x04", 16),
            Err(Error::Long {
                length: 256,
                limit: 16
            })
        );
        assert_eq!(
            next(b"D\x7f\xff\xff\xff", usize::MAX),
            Err(Error::Long {
                length: 0x7FFF_FFFB,
                limit: LONGEST
            })
        );
    }

    #[test]
    #[should_panic(expected = "at most LONGEST bytes")]
    fn a_body_over_the_longest_is_never_written() {
        let _ = super::length(LONGEST + 1);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn any_frame_written_is_read_back(tag in any::<u8>(), body in proptest::collection::vec(any::<u8>(), 0..64)) {
            let written = write(tag, &body);
            let Next::Whole(frame) = next(&written, LONGEST).unwrap() else {
                panic!("a whole message");
            };
            proptest::prop_assert_eq!(frame.tag, tag);
            proptest::prop_assert_eq!(frame.body, &body[..]);
            proptest::prop_assert_eq!(frame.size(), written.len());
        }
    }
}
