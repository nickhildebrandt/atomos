// SPDX-License-Identifier: Apache-2.0

//! Where an HTTP/1.1 response ends, on a link that carries one exchange at
//! a time and never closes: IPP over USB (decision 0305, roadmap M22.95).
//!
//! Over TCP a response no client finished reading goes with its
//! connection. An interface of IPP over USB stays: the bytes of a response
//! abandoned half-read are still coming, and the next exchange would read
//! them as its own. So the link's transport follows each response as it
//! passes -- not reading it, which `ureq` does, but knowing where it ends
//! -- so that a response read to its end leaves the link ready for the
//! next, and one abandoned can be read on to its end and thrown away
//! (ipp-usb's draining) before the link is used again.
//!
//! The head is read by `ureq`'s own reader (`ureq_proto::parser`), and
//! where its body ends follows RFC 9112 section 6.3 as `ureq` follows it:
//! none after `HEAD`, a `1xx`, `204` or `304`; chunks where the last
//! transfer coding is `chunked` (section 7.1), each size line at most 20
//! bytes, as `ureq` reads it; else `Content-Length`. A response with
//! neither -- or with a transfer coding whose last is not `chunked`, rule
//! 4 -- ends only when its connection does, which a USB interface never
//! does, and is refused ([`Unended::Unbounded`]).
//!
//! A connection over TLS that ends without TLS's closure -- RFC 9112
//! section 9.8's incomplete close -- is followed the same way
//! (the crate's `closure`, whose error is [`crate::Incomplete`]): whether
//! the response it cut came whole is told by where its framing says it
//! ends ([`Framing::complete_by_its_framing`]).
//!
//! What a device sends before a status line -- the owner's `LiDE 400` sends
//! stray bytes on an interface after a response it ended (scan.md section
//! 9) -- is no part of any response and is passed over, up to
//! [`MOST_STRAY`] bytes; what it sends after a response's end, in the same
//! transfer, is passed over too. The head is held until it is whole, at
//! most [`MOST_HEAD`] bytes, and handed on only then, so that a reader
//! never sees bytes before its status line.

use std::fmt;

/// The most bytes passed over before a status line.
pub const MOST_STRAY: usize = 64 * 1024;

/// The longest head held, `ureq`'s own default bound.
pub const MOST_HEAD: usize = 64 * 1024;

/// The longest chunk-size line, as `ureq` reads one.
const MOST_SIZE_LINE: usize = 20;

/// The longest line of a trailer.
const MOST_TRAILER_LINE: usize = 8 * 1024;

/// The most header fields a head may have, `ureq`'s own bound.
const MOST_FIELDS: usize = 128;

/// The beginning of a status line.
const STATUS: &[u8] = b"HTTP/";

/// What follows a chunk's data at the least: its line's end and the last
/// chunk with the end of an empty trailer, `\r\n0\r\n\r\n`.
const LAST_CHUNK: u64 = 7;

/// Why a response's end on a link cannot be known: a request over the
/// links fails with it as [`crate::Unframed::Unended`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Unended {
    /// More than [`MOST_STRAY`] bytes came before a status line.
    #[error("the device sent more than {MOST_STRAY} bytes before a response")]
    Stray,
    /// The head is no HTTP response's, or is longer than [`MOST_HEAD`].
    #[error("the response's head does not read")]
    Head,
    /// The response says neither its length nor chunks, says a length
    /// that is no number, or names a transfer coding other than chunked
    /// last.
    #[error("the response does not say where it ends, which a link that never closes needs")]
    Unbounded,
    /// A chunk's size line, or a trailer's line, does not read.
    #[error("the response's chunks do not read")]
    Chunks,
}

/// Where in a response the bytes are.
#[derive(Clone, PartialEq, Eq)]
enum State {
    /// Before its status line, or in its head.
    Head { started: bool },
    /// In a body of a known length: what is left of it.
    Length(u64),
    /// In a chunked body.
    Chunked(Chunk),
    /// After its end.
    Ended,
}

/// Where in a chunked body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Chunk {
    /// In a size line.
    Size,
    /// In a chunk's data: what is left of it.
    Data(u64),
    /// In the line's end after a chunk's data.
    DataEnd,
    /// In the trailer, after the last chunk.
    Trailer,
}

impl fmt::Debug for State {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Head { started } => write!(formatter, "Head {{ started: {started} }}"),
            Self::Length(left) => write!(formatter, "Length({left})"),
            Self::Chunked(chunk) => write!(formatter, "Chunked({chunk:?})"),
            Self::Ended => formatter.write_str("Ended"),
        }
    }
}

/// One response followed from its first byte to its end.
#[derive(Debug, Clone)]
pub struct Framing {
    head_request: bool,
    state: State,
    /// The head held until whole, or the line being read of a chunked
    /// body.
    held: Vec<u8>,
    stray: usize,
}

impl Framing {
    /// The response to a request of the method `HEAD` where `head_request`,
    /// of any other where not.
    #[must_use]
    pub const fn new(head_request: bool) -> Self {
        Self {
            head_request,
            state: State::Head { started: false },
            held: Vec::new(),
            stray: 0,
        }
    }

    /// Whether the response has ended.
    #[must_use]
    pub fn ended(&self) -> bool {
        self.state == State::Ended
    }

    /// Whether a connection that ends here, without TLS's closure, ended a
    /// response that came whole by its own framing, as RFC 9112 section 9.8
    /// lets a client take it: as much as its `Content-Length` said, or its
    /// terminal chunk (the trailer after it may be cut), or none after
    /// `HEAD`, a `204` or a `304` -- its end reached. A response that says
    /// neither is refused by [`Framing::take`] ([`Unended::Unbounded`]),
    /// and is complete only with the closure.
    #[must_use]
    pub fn complete_by_its_framing(&self) -> bool {
        matches!(self.state, State::Ended | State::Chunked(Chunk::Trailer))
    }

    /// The fewest bytes still certain to belong to the response: the rest
    /// of a body of a known length; the rest of a chunk's data, its line's
    /// end and the last chunk's five bytes; one where no more is known;
    /// none after its end.
    ///
    /// A transfer from a device that asks no more than this many -- in
    /// whole packets -- cannot outlast the response: the device sends at
    /// least as many, and a response that ends in a full packet still
    /// fills the transfer. usbfs throws away what a transfer received
    /// where its time runs out (`proc_bulk`), so a transfer that asked
    /// past a response's end would hold its last bytes until then.
    #[must_use]
    pub fn certain(&self) -> u64 {
        match self.state {
            State::Length(left) => left,
            State::Chunked(Chunk::Data(left)) => left.saturating_add(LAST_CHUNK),
            State::Head { .. } | State::Chunked(_) => 1,
            State::Ended => 0,
        }
    }

    /// `bytes`, as they came after the bytes before: those of the response
    /// appended to `out` -- its head once whole, then its body -- up to its
    /// end; what comes before its status line, or after its end, passed
    /// over. A follower that keeps nothing of the response gives an `out`
    /// that drops what it is given.
    ///
    /// # Errors
    ///
    /// [`Unended`], where the response's end cannot be known.
    pub fn take<O>(&mut self, mut bytes: &[u8], out: &mut O) -> Result<(), Unended>
    where
        O: for<'byte> Extend<&'byte u8>,
    {
        while !bytes.is_empty() {
            bytes = match self.state.clone() {
                State::Ended => return Ok(()),
                State::Head { started } => self.head(bytes, started, out)?,
                State::Length(left) => {
                    let taken = usize::try_from(left).unwrap_or(usize::MAX).min(bytes.len());
                    out.extend(&bytes[..taken]);
                    self.state = match left - taken as u64 {
                        0 => State::Ended,
                        left => State::Length(left),
                    };
                    &bytes[taken..]
                }
                State::Chunked(chunk) => self.chunked(chunk, bytes, out)?,
            };
        }
        Ok(())
    }

    /// `bytes` in the head: held until the head is whole, the stray bytes
    /// before it passed over; the rest after it.
    fn head<'a, O>(
        &mut self,
        bytes: &'a [u8],
        started: bool,
        out: &mut O,
    ) -> Result<&'a [u8], Unended>
    where
        O: for<'byte> Extend<&'byte u8>,
    {
        self.held.extend_from_slice(bytes);
        if !started {
            let at = status_line(&self.held).unwrap_or_else(|| {
                // A status line's beginning cut off at the end is kept.
                self.held.len() - self.held.len().min(STATUS.len())
            });
            self.stray += at;
            self.held.drain(..at);
            if self.stray > MOST_STRAY {
                return Err(Unended::Stray);
            }
            if !self.held.starts_with(STATUS) {
                return Ok(&[]);
            }
            self.state = State::Head { started: true };
        }
        let parsed = ureq_proto::parser::try_parse_response::<MOST_FIELDS>(&self.held)
            .map_err(|_| Unended::Head)?;
        let Some((length, response)) = parsed else {
            if self.held.len() > MOST_HEAD {
                return Err(Unended::Head);
            }
            return Ok(&[]);
        };
        // Held whole or cut anywhere, a head is held to the same bound.
        if length > MOST_HEAD {
            return Err(Unended::Head);
        }
        // A head held before this call was not whole: it ends in these
        // bytes, and what follows it is theirs.
        let rest = self.held.len() - length;
        out.extend(&self.held[..length]);
        self.held.clear();
        self.state = body(self.head_request, &response)?;
        Ok(&bytes[bytes.len() - rest..])
    }

    /// `bytes` in a chunked body at `chunk`: the rest after its end.
    fn chunked<'a, O>(
        &mut self,
        chunk: Chunk,
        bytes: &'a [u8],
        out: &mut O,
    ) -> Result<&'a [u8], Unended>
    where
        O: for<'byte> Extend<&'byte u8>,
    {
        match chunk {
            Chunk::Data(left) => {
                let taken = usize::try_from(left).unwrap_or(usize::MAX).min(bytes.len());
                out.extend(&bytes[..taken]);
                self.state = State::Chunked(match left - taken as u64 {
                    0 => Chunk::DataEnd,
                    left => Chunk::Data(left),
                });
                Ok(&bytes[taken..])
            }
            Chunk::Size | Chunk::DataEnd | Chunk::Trailer => {
                let Some(line_end) = bytes.iter().position(|byte| *byte == b'\n') else {
                    self.held.extend_from_slice(bytes);
                    out.extend(bytes);
                    self.line_within(chunk)?;
                    return Ok(&[]);
                };
                self.held.extend_from_slice(&bytes[..=line_end]);
                out.extend(&bytes[..=line_end]);
                self.line_within(chunk)?;
                let line = std::mem::take(&mut self.held);
                let line = line.strip_suffix(b"\r\n").ok_or(Unended::Chunks)?;
                self.state = match chunk {
                    Chunk::Size => match size(line)? {
                        0 => State::Chunked(Chunk::Trailer),
                        size => State::Chunked(Chunk::Data(size)),
                    },
                    // Two bytes at most, `\r\n` taken off: empty.
                    Chunk::DataEnd => State::Chunked(Chunk::Size),
                    Chunk::Trailer if line.is_empty() => State::Ended,
                    Chunk::Trailer | Chunk::Data(_) => State::Chunked(Chunk::Trailer),
                };
                Ok(&bytes[line_end + 1..])
            }
        }
    }

    /// Whether the line held is within its kind's bound.
    fn line_within(&self, chunk: Chunk) -> Result<(), Unended> {
        let most = match chunk {
            // Its digits, extension and line's end.
            Chunk::Size => MOST_SIZE_LINE + 2,
            Chunk::DataEnd => 2,
            Chunk::Trailer | Chunk::Data(_) => MOST_TRAILER_LINE,
        };
        if self.held.len() > most {
            return Err(Unended::Chunks);
        }
        Ok(())
    }
}

/// Where in `bytes` a status line begins: its first `HTTP/`. Stray bytes
/// may end anyhow -- in no line's end at all -- so a status line is not
/// required to begin a line.
fn status_line(bytes: &[u8]) -> Option<usize> {
    bytes
        .windows(STATUS.len())
        .position(|window| window == STATUS)
}

/// A chunk's size, from its size line without the line's end: one
/// hexadecimal digit or more (RFC 9112 section 7.1), spaces or tabs after
/// them, an extension after a `;` passed over.
fn size(line: &[u8]) -> Result<u64, Unended> {
    let digits = line.split(|byte| *byte == b';').next().unwrap_or_default();
    let mut digits = digits;
    while let [rest @ .., b' ' | b'\t'] = digits {
        digits = rest;
    }
    if digits.is_empty() || !digits.iter().all(u8::is_ascii_hexdigit) {
        return Err(Unended::Chunks);
    }
    std::str::from_utf8(digits)
        .ok()
        .and_then(|digits| u64::from_str_radix(digits, 16).ok())
        .ok_or(Unended::Chunks)
}

/// Where the body of `response`, to a `HEAD` where `head_request`, ends.
fn body(head_request: bool, response: &ureq::http::Response<()>) -> Result<State, Unended> {
    let status = response.status().as_u16();
    if (100..200).contains(&status) {
        // An interim response: the final one follows.
        return Ok(State::Head { started: true });
    }
    if head_request || status == 204 || status == 304 {
        return Ok(State::Ended);
    }
    let headers = response.headers();
    let codings = headers.get_all(ureq::http::header::TRANSFER_ENCODING);
    if codings.iter().next().is_some() {
        // Chunked last, or the body ends when the connection does (rule
        // 4), whatever a `Content-Length` says.
        let chunked = codings
            .iter()
            .filter_map(|value| value.to_str().ok())
            .flat_map(|value| value.split(','))
            .last()
            .is_some_and(|coding| coding.trim().eq_ignore_ascii_case("chunked"));
        if !chunked {
            return Err(Unended::Unbounded);
        }
        return Ok(State::Chunked(Chunk::Size));
    }
    let length = headers
        .get(ureq::http::header::CONTENT_LENGTH)
        .ok_or(Unended::Unbounded)?
        .to_str()
        .ok()
        .and_then(|value| value.trim().parse::<u64>().ok())
        .ok_or(Unended::Unbounded)?;
    Ok(match length {
        0 => State::Ended,
        length => State::Length(length),
    })
}
