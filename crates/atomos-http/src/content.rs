// SPDX-License-Identifier: Apache-2.0

//! Follows `ureq-proto`: `src/body.rs`, `src/chunk.rs`, `src/error.rs`; ranges
//! in place of copies, a chunk's line judged whole, its extensions read to
//! their grammar and bounded, and the trailers read and bounded are atomos's
//! own.
//!
//! A message's content read and written by its framing (RFC 9112 sections
//! 6 and 7): a length's bytes, chunks -- each chunk's size in hexadecimal
//! digits, its extensions held to their grammar and bounded, its data and
//! its line's end -- with the trailer section after the last, or a
//! response's bytes to its connection's close.
//!
//! The reader copies nothing: each reading names where in its input the
//! content it found lies, so that a driver hands those bytes on as they
//! are. A chunk's line and the trailer section are judged whole, as a
//! head's lines are, so that every beginning of a content that reads is
//! waited for and never refused, and a line feed alone, a carriage return
//! alone, an extension a quoted string ends early (actix-http's
//! RUSTSEC-2026-0553) and a trailer section a line feed alone ends
//! (RUSTSEC-2026-0552) are refused wherever they stand -- each line for
//! the fault its first bytes show, so that the same bytes are refused
//! alike whether they come at once or apart.

use std::io::Write as _;
use std::ops::Range;

use crate::framing::{self, Delimitation, Framing};
use crate::grammar::{self, Lines};
use crate::{Error, Fields, Limits, MessageLimits};

/// The most hexadecimal digits a chunk's size is written with: sixteen
/// hold any size of sixty-four bits.
const SIZE_DIGITS: usize = 16;

/// What one reading of a content found: how many bytes of the input it
/// took, and where in the input the content among them lies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Piece {
    /// How many bytes of the input were taken: the content's, and the
    /// framing's around it.
    pub taken: usize,
    /// Where the content lies in the input: within the bytes taken, and
    /// empty where the bytes taken held only framing, or none were.
    pub content: Range<usize>,
}

atomos_error::error! {
    /// Why a content cannot be read on: its framing is broken, or it outgrew
    /// its reader's limits, or its connection closed before its end.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Malformed {
        /// A chunk's line that is no `chunk-size [ chunk-ext ] CRLF`.
        #[error(
            "a chunk's line is no size of hexadecimal digits with extensions and its end (RFC 9112 section 7.1)"
        )]
        ChunkLine,
        /// A chunk's size of more than sixteen digits.
        #[error("a chunk's size is written with more than 16 digits")]
        ChunkSize,
        /// A chunk's data not followed by a carriage return and a line feed.
        #[error("a chunk's data is not followed by its line's end (RFC 9112 section 7.1)")]
        ChunkEnd,
        /// A line of the content's framing ended by a line feed alone.
        #[error("a line of the content's framing ends in a line feed alone (RFC 9112 section 2.2)")]
        BareLineFeed,
        /// A carriage return that no line feed follows in the content's
        /// framing.
        #[error(
            "a line of the content's framing holds a carriage return that no line feed follows (RFC 9112 section 2.2)"
        )]
        BareCarriageReturn,
        /// Chunk extensions beyond the reader's limit, over the whole content.
        #[error("the chunks' extensions hold more than {most} bytes")]
        Extensions {
            /// The limit.
            most: usize,
        },
        /// Content beyond the reader's limit.
        #[error("the content is longer than {most} bytes")]
        Long {
            /// The limit.
            most: u64,
        },
        /// A trailer section that does not read as fields.
        #[error("the trailer section is no fields")]
        Trailers(#[source] Error),
        /// A trailer that frames the message, routes it or rules its
        /// connection.
        #[error("the trailer section holds {name}, which is never a trailer (RFC 9110 section 6.5.1)")]
        Untrailed {
            /// The field's name.
            name: &'static str,
        },
        /// The connection closed before the content's end.
        #[error("the connection closed before the content's end")]
        Truncated,
    }
}

/// Where a content's reading stands.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Reading {
    /// So many bytes of content are still to come.
    Length(u64),
    /// A chunk's line comes next.
    Size,
    /// So many bytes of the chunk's data are still to come.
    Data(u64),
    /// The end of a chunk's data, a carriage return and a line feed,
    /// comes next.
    DataEnd,
    /// The trailer section comes next.
    Trailers,
    /// Bytes to the connection's close.
    Close,
    /// The content has ended.
    Ended,
    /// The content was refused, for good.
    Refused(Malformed),
}

/// A reader of a content by its framing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decoder {
    reading: Reading,
    /// The content's bytes so far, held to the limit.
    length: u64,
    /// The extensions' bytes so far, held to the limit.
    extension: usize,
    limits: MessageLimits,
    trailers: Fields,
}

impl Decoder {
    /// A reader of a content delimited as `delimitation` says, held to
    /// `limits`: one for a length past them refuses at its first reading.
    #[must_use]
    pub fn new(delimitation: Delimitation, limits: MessageLimits) -> Self {
        let reading = match delimitation {
            Delimitation::Framed(Framing::Empty | Framing::Length(0)) => Reading::Ended,
            Delimitation::Framed(Framing::Length(length)) if length > limits.length => {
                Reading::Refused(Malformed::Long {
                    most: limits.length,
                })
            }
            Delimitation::Framed(Framing::Length(length)) => Reading::Length(length),
            Delimitation::Framed(Framing::Chunked) => Reading::Size,
            Delimitation::Close => Reading::Close,
        };
        Self {
            reading,
            length: 0,
            extension: 0,
            limits,
            trailers: Fields::default(),
        }
    }

    /// The content that begins `input`: how many bytes were taken, and
    /// where among them content lies. A reading that takes nothing waits
    /// for more input; one that takes bytes is followed by another on what
    /// is left, until the content has [`ended`](Self::ended).
    ///
    /// # Errors
    ///
    /// [`Malformed`]: the framing is broken or a limit outgrown. A reader
    /// that refused refuses every later reading alike.
    pub fn read(&mut self, input: &[u8]) -> Result<Piece, Malformed> {
        let mut taken = 0;
        loop {
            let rest = &input[taken..];
            match self.reading {
                Reading::Length(left) => {
                    let given = clamp(left, rest.len());
                    let left = left - given as u64;
                    self.reading = if left == 0 {
                        Reading::Ended
                    } else {
                        Reading::Length(left)
                    };
                    return Ok(Piece {
                        taken: taken + given,
                        content: taken..taken + given,
                    });
                }
                Reading::Data(left) => {
                    let given = clamp(left, rest.len());
                    let left = left - given as u64;
                    self.reading = if left == 0 {
                        Reading::DataEnd
                    } else {
                        Reading::Data(left)
                    };
                    return Ok(Piece {
                        taken: taken + given,
                        content: taken..taken + given,
                    });
                }
                Reading::Close => {
                    let length = self.length.saturating_add(rest.len() as u64);
                    if length > self.limits.length {
                        return Err(self.refuse(Malformed::Long {
                            most: self.limits.length,
                        }));
                    }
                    self.length = length;
                    return Ok(Piece {
                        taken: input.len(),
                        content: taken..input.len(),
                    });
                }
                Reading::Ended => {
                    return Ok(Piece {
                        taken,
                        content: taken..taken,
                    });
                }
                Reading::Refused(why) => return Err(why),
                Reading::Size => match self.size(rest) {
                    Ok(Some(length)) => taken += length,
                    Ok(None) => {
                        return Ok(Piece {
                            taken,
                            content: taken..taken,
                        });
                    }
                    Err(why) => return Err(self.refuse(why)),
                },
                Reading::DataEnd => match rest {
                    [b'\r', b'\n', ..] => {
                        taken += 2;
                        self.reading = Reading::Size;
                    }
                    [] | [b'\r'] => {
                        return Ok(Piece {
                            taken,
                            content: taken..taken,
                        });
                    }
                    _ => return Err(self.refuse(Malformed::ChunkEnd)),
                },
                Reading::Trailers => match self.trailer_section(rest) {
                    Ok(Some(length)) => {
                        taken += length;
                        self.reading = Reading::Ended;
                    }
                    Ok(None) => {
                        return Ok(Piece {
                            taken,
                            content: taken..taken,
                        });
                    }
                    Err(why) => return Err(self.refuse(why)),
                },
            }
        }
    }

    /// Refused for good, for `why`.
    fn refuse(&mut self, why: Malformed) -> Malformed {
        self.reading = Reading::Refused(why);
        why
    }

    /// The chunk's line that begins `input`, read whole: how many bytes it
    /// took, none where it has not ended.
    fn size(&mut self, input: &[u8]) -> Result<Option<usize>, Malformed> {
        // The most a chunk's line may be: its digits, the extensions left
        // within the limit, its end.
        let most = (self.limits.extension - self.extension).saturating_add(SIZE_DIGITS + 2);
        // Judged on the line's longest beginning alone, each fault at the
        // byte that shows it and the first refused, so that the same bytes
        // are judged alike however they come: a carriage return another
        // byte than a line feed follows, a size of more digits than any
        // length has, and a line past its most with no end.
        let window = &input[..input.len().min(most.saturating_add(1))];
        let end = window.iter().position(|&byte| byte == b'\n');
        let before = &window[..end.unwrap_or(window.len())];
        let digits = before
            .iter()
            .take_while(|byte| byte.is_ascii_hexdigit())
            .count();
        let faults = [
            (grammar::bare_return(before), Malformed::BareCarriageReturn),
            (
                (digits > SIZE_DIGITS).then_some(SIZE_DIGITS + 1),
                Malformed::ChunkSize,
            ),
            (
                (end.is_none() && input.len() > most).then_some(most.saturating_add(1)),
                Malformed::Extensions {
                    most: self.limits.extension,
                },
            ),
        ];
        if let Some(fault) = grammar::first_shown(before, faults) {
            return Err(fault);
        }
        let Some(end) = end else {
            return Ok(None);
        };
        let line = before.strip_suffix(b"\r").ok_or(Malformed::BareLineFeed)?;
        if digits == 0 {
            return Err(Malformed::ChunkLine);
        }
        let (size, extensions) = line.split_at(digits);
        if !extended(extensions) {
            return Err(Malformed::ChunkLine);
        }
        self.extension += extensions.len();
        if self.extension > self.limits.extension {
            return Err(Malformed::Extensions {
                most: self.limits.extension,
            });
        }
        let size = size.iter().fold(0_u64, |size, &digit| {
            (size << 4) | u64::from(hexadecimal(digit))
        });
        let length = self
            .length
            .checked_add(size)
            .filter(|&length| length <= self.limits.length)
            .ok_or(Malformed::Long {
                most: self.limits.length,
            })?;
        self.length = length;
        self.reading = if size == 0 {
            Reading::Trailers
        } else {
            Reading::Data(size)
        };
        Ok(Some(end + 1))
    }

    /// The trailer section that begins `input`, read whole as fields: how
    /// many bytes it took, none where it has not ended.
    fn trailer_section(&mut self, input: &[u8]) -> Result<Option<usize>, Malformed> {
        let limits = Limits {
            line: self.limits.trailers,
            fields: self.limits.head.fields,
            head: self.limits.trailers,
        };
        let mut lines = Lines::new(input, &limits);
        match lines.fields() {
            Ok(Some(fields)) => {
                if let Some(name) = framing::untrailed(&fields) {
                    return Err(Malformed::Untrailed { name });
                }
                self.trailers = fields;
                Ok(Some(lines.taken()))
            }
            Ok(None) => Ok(None),
            Err(Error::BareLineFeed { .. }) => Err(Malformed::BareLineFeed),
            Err(Error::BareCarriageReturn { .. }) => Err(Malformed::BareCarriageReturn),
            Err(why) => Err(Malformed::Trailers(why)),
        }
    }

    /// Whether the content has ended: its length read, its last chunk and
    /// trailer section, or nothing to read at all.
    #[must_use]
    pub fn ended(&self) -> bool {
        self.reading == Reading::Ended
    }

    /// The fewest bytes still certain to belong to the content and its
    /// framing: the rest of a length; the rest of a chunk's data, its
    /// line's end and the last chunk's line and the empty line after it;
    /// one where no more is known -- a chunk's line, a trailer section, a
    /// content to the close; none after its end, or once refused.
    ///
    /// A transport that asks its peer for no more than this -- a link that
    /// never closes, whose transfers end only when full (IPP over USB) --
    /// cannot ask past the message's end.
    #[must_use]
    pub fn certain(&self) -> u64 {
        // A chunk's line end, then `0\r\n\r\n`.
        const LAST_CHUNK: u64 = 7;
        match self.reading {
            Reading::Length(left) => left,
            Reading::Data(left) => left.saturating_add(LAST_CHUNK),
            Reading::Size | Reading::DataEnd | Reading::Trailers | Reading::Close => 1,
            Reading::Ended | Reading::Refused(_) => 0,
        }
    }

    /// The bytes still to come of a content whose framing states its
    /// length (RFC 9112 section 6.3, rule 6): none for one framed
    /// otherwise -- chunked, to the close --, ended or refused.
    #[must_use]
    pub fn left(&self) -> Option<u64> {
        match self.reading {
            Reading::Length(left) => Some(left),
            _ => None,
        }
    }

    /// Whether the last chunk has come and only the trailer section is
    /// left: a content complete by its framing (RFC 9112 section 9.8), for
    /// a reader that may take an end of its connection there.
    #[must_use]
    pub fn trailing(&self) -> bool {
        self.reading == Reading::Trailers
    }

    /// Whether the content ends with its connection's close alone (RFC 9112
    /// section 6.3, rule 8): a content no transport that never closes can
    /// carry.
    #[must_use]
    pub fn close_delimited(&self) -> bool {
        self.reading == Reading::Close
    }

    /// The content's connection closed: the end of a content read to the
    /// close, and of no other.
    ///
    /// # Errors
    ///
    /// [`Malformed::Truncated`] where the content had not ended.
    pub fn close(&mut self) -> Result<(), Malformed> {
        match self.reading {
            Reading::Close | Reading::Ended => {
                self.reading = Reading::Ended;
                Ok(())
            }
            _ => Err(self.refuse(Malformed::Truncated)),
        }
    }

    /// The trailer section of a chunked content, once read: never merged
    /// into the head, since a field there is the sender's afterthought, not
    /// a framing (RFC 9110 section 6.5.1).
    #[must_use]
    pub fn trailers(&self) -> &Fields {
        &self.trailers
    }
}

/// The least of `left` and `available`.
fn clamp(left: u64, available: usize) -> usize {
    usize::try_from(left).map_or(available, |left| left.min(available))
}

/// The value of the hexadecimal digit `digit`.
fn hexadecimal(digit: u8) -> u8 {
    match digit {
        b'0'..=b'9' => digit - b'0',
        b'a'..=b'f' => digit - b'a' + 10,
        _ => digit - b'A' + 10,
    }
}

/// Whether `bytes` are chunk extensions (RFC 9112 section 7.1.1):
/// `*( BWS ";" BWS name [ BWS "=" BWS ( token / quoted-string ) ] )`.
fn extended(mut bytes: &[u8]) -> bool {
    let skip_white = |bytes: &mut &[u8]| {
        while let [byte, rest @ ..] = *bytes
            && grammar::white(*byte)
        {
            *bytes = rest;
        }
    };
    let token = |bytes: &mut &[u8]| {
        let length = bytes
            .iter()
            .take_while(|&&byte| grammar::tchar(byte))
            .count();
        *bytes = &bytes[length..];
        length > 0
    };
    loop {
        // White space stands before a `;` alone: none ends the line.
        let before = bytes;
        skip_white(&mut bytes);
        let Some(rest) = bytes.strip_prefix(b";") else {
            return before.is_empty();
        };
        bytes = rest;
        skip_white(&mut bytes);
        if !token(&mut bytes) {
            return false;
        }
        let mut after = bytes;
        skip_white(&mut after);
        let Some(value) = after.strip_prefix(b"=") else {
            continue;
        };
        bytes = value;
        skip_white(&mut bytes);
        if let Some(quoted) = bytes.strip_prefix(b"\"") {
            match crate::parameter::quoted_end(quoted) {
                Some(rest) => bytes = rest,
                None => return false,
            }
        } else if !token(&mut bytes) {
            return false;
        }
    }
}

atomos_error::error! {
    /// Why content could not be written as its framing says.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Unwritten {
        /// More content than the length said.
        #[error("the content is longer than the {length} bytes its Content-Length said")]
        Excess {
            /// The length said.
            length: u64,
        },
        /// Less content than the length said, at its end.
        #[error("the content ended {left} bytes short of its Content-Length")]
        Short {
            /// The bytes not written.
            left: u64,
        },
        /// Trailers for a content that is not chunked.
        #[error("trailers end a chunked content alone (RFC 9112 section 7.1.2)")]
        Trailers,
        /// A trailer that frames the message, routes it or rules its
        /// connection.
        #[error("the trailers hold {name}, which is never a trailer (RFC 9110 section 6.5.1)")]
        Untrailed {
            /// The field's name.
            name: &'static str,
        },
    }
}

/// How far a content's writing has come.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Writing {
    /// So many bytes of the length are still to come.
    Length { length: u64, left: u64 },
    /// Chunks.
    Chunked,
}

/// A writer of a content by its framing: neither copied nor cloned, so
/// that one content is finished once.
#[derive(Debug, PartialEq, Eq)]
pub struct Encoder {
    writing: Writing,
}

impl Encoder {
    /// A writer of a content framed as `framing` says.
    #[must_use]
    pub fn new(framing: Framing) -> Self {
        let writing = match framing {
            Framing::Empty => Writing::Length { length: 0, left: 0 },
            Framing::Length(length) => Writing::Length {
                length,
                left: length,
            },
            Framing::Chunked => Writing::Chunked,
        };
        Self { writing }
    }

    /// `data`, written after `out` as the framing frames it: as it is for
    /// a length, as one chunk for chunks -- nothing for no data, so that
    /// no empty chunk ends a content early.
    ///
    /// # Errors
    ///
    /// [`Unwritten::Excess`]: more than the length said.
    pub fn write(&mut self, data: &[u8], out: &mut Vec<u8>) -> Result<(), Unwritten> {
        match &mut self.writing {
            Writing::Length { length, left } => {
                let given = data.len() as u64;
                if given > *left {
                    return Err(Unwritten::Excess { length: *length });
                }
                *left -= given;
                out.extend_from_slice(data);
            }
            Writing::Chunked if data.is_empty() => {}
            Writing::Chunked => {
                out.reserve(data.len() + SIZE_DIGITS + 4);
                write_hexadecimal(out, data.len() as u64);
                out.extend_from_slice(b"\r\n");
                out.extend_from_slice(data);
                out.extend_from_slice(b"\r\n");
            }
        }
        Ok(())
    }

    /// The content's end, written after `out`: for chunks the last chunk,
    /// `trailers`, and the empty line.
    ///
    /// # Errors
    ///
    /// [`Unwritten::Short`]: less than the length said;
    /// [`Unwritten::Trailers`]: trailers for a content not chunked;
    /// [`Unwritten::Untrailed`]: a trailer that frames the message, routes
    /// it or rules its connection.
    pub fn finish(self, trailers: &Fields, out: &mut Vec<u8>) -> Result<(), Unwritten> {
        match self.writing {
            Writing::Length { .. } if !trailers.is_empty() => Err(Unwritten::Trailers),
            Writing::Length { left: 0, .. } => Ok(()),
            Writing::Length { left, .. } => Err(Unwritten::Short { left }),
            Writing::Chunked => {
                if let Some(name) = framing::untrailed(trailers) {
                    return Err(Unwritten::Untrailed { name });
                }
                out.extend_from_slice(b"0\r\n");
                trailers.write(out);
                out.extend_from_slice(b"\r\n");
                Ok(())
            }
        }
    }
}

/// `value` in lower-case hexadecimal digits, without leading zeros,
/// written after `out`.
fn write_hexadecimal(out: &mut Vec<u8>, value: u64) {
    // A number in hexadecimal notation, as std writes it; a vector takes
    // every byte, so the writing cannot fail.
    write!(out, "{value:x}").unwrap_or_default();
}

#[cfg(test)]
mod tests {
    use super::{Decoder, Encoder, Malformed, Piece, Unwritten, extended, write_hexadecimal};
    use crate::framing::{Delimitation, Framing};
    use crate::{Error, Fields, Limits, MessageLimits};

    const LIMITS: MessageLimits = MessageLimits {
        head: Limits::STANDARD,
        length: 1 << 20,
        extension: 64,
        trailers: 256,
        interim: 4,
    };

    /// The content of `input`, read whole by one reader and taken in pieces
    /// as a driver takes them; the bytes taken.
    fn whole(
        delimitation: Delimitation,
        input: &[u8],
    ) -> Result<(Vec<u8>, usize, Decoder), Malformed> {
        let mut decoder = Decoder::new(delimitation, LIMITS);
        let mut content = Vec::new();
        let mut at = 0;
        loop {
            let Piece {
                taken,
                content: range,
            } = decoder.read(&input[at..])?;
            content.extend_from_slice(&input[at..][range]);
            at += taken;
            if taken == 0 {
                return Ok((content, at, decoder));
            }
        }
    }

    /// Verifies: REQ-HTTP-8. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn a_length_s_bytes_are_the_content_and_nothing_after_it() {
        let (content, taken, decoder) =
            whole(Delimitation::Framed(Framing::Length(5)), b"helloNEXT").expect("a content");
        assert_eq!(
            (content.as_slice(), taken, decoder.ended()),
            (&b"hello"[..], 5, true)
        );
        let (content, taken, decoder) =
            whole(Delimitation::Framed(Framing::Length(5)), b"hel").expect("a beginning");
        assert_eq!(
            (content.as_slice(), taken, decoder.ended()),
            (&b"hel"[..], 3, false)
        );
        let (_, taken, decoder) =
            whole(Delimitation::Framed(Framing::Empty), b"NEXT").expect("no content");
        assert_eq!((taken, decoder.ended()), (0, true));
        let (_, _, decoder) =
            whole(Delimitation::Framed(Framing::Length(0)), b"").expect("no content");
        assert!(decoder.ended());
    }

    /// Verifies: REQ-HTTP-11, REQ-HTTP-12. Technique: syntax, partition. Oracle: specification.
    #[test]
    fn chunks_are_read_to_the_last_and_their_trailers_kept_apart() {
        let input = b"4\r\nWiki\r\n5;name=value;q=\"a \\\"b\\\"\"\r\npedia\r\n0\r\nExpires: never\r\n\r\nNEXT";
        let (content, taken, decoder) =
            whole(Delimitation::Framed(Framing::Chunked), input).expect("a content");
        assert_eq!(content, b"Wikipedia");
        assert_eq!(taken, input.len() - 4);
        assert!(decoder.ended());
        assert_eq!(decoder.trailers().text("expires"), Some("never"));
        // Upper-case digits and leading zeros are digits.
        let (content, _, decoder) = whole(
            Delimitation::Framed(Framing::Chunked),
            b"000A\r\n0123456789\r\n0\r\n\r\n",
        )
        .expect("a content");
        assert_eq!((content.len(), decoder.ended()), (10, true));
    }

    /// Verifies: REQ-HTTP-13, REQ-HTTP-11. Technique: exhaustive, metamorphic.
    /// Oracle: relation (a byte at a time reads as the whole).
    #[test]
    fn every_beginning_of_chunks_is_waited_for() {
        let input = b"4;a=b\r\nWiki\r\n0\r\nX: y\r\n\r\n";
        for end in 0..input.len() {
            let (_, _, decoder) = whole(Delimitation::Framed(Framing::Chunked), &input[..end])
                .unwrap_or_else(|why| panic!("{end}: {why}"));
            assert!(!decoder.ended(), "{end}");
        }
        // Fed a byte at a time, as a slow peer sends it.
        let mut decoder = Decoder::new(Delimitation::Framed(Framing::Chunked), LIMITS);
        let mut held = Vec::new();
        let mut content = Vec::new();
        for &byte in input {
            held.push(byte);
            loop {
                let piece = decoder.read(&held).expect("a content");
                content.extend_from_slice(&held[piece.content.clone()]);
                held.drain(..piece.taken);
                if piece.taken == 0 {
                    break;
                }
            }
        }
        assert_eq!((content.as_slice(), decoder.ended()), (&b"Wiki"[..], true));
    }

    /// Verifies: REQ-HTTP-11, REQ-HTTP-12. Technique: partition, syntax. Oracle: specification.
    #[test]
    fn every_malformed_chunk_is_refused_where_it_stands() {
        // Partition of RFC 9112 section 7.1's faults, and the classes the
        // advisories of actix-http (RUSTSEC-2026-0446, -0552, -0553) and
        // the HTTP Garden's paper found readers to differ on.
        for (input, why) in [
            (&b"x\r\n"[..], Malformed::ChunkLine),
            (b"\r\n", Malformed::ChunkLine),
            (b" 4\r\nWiki\r\n", Malformed::ChunkLine),
            (b"4 x\r\nWiki\r\n", Malformed::ChunkLine),
            (b"0x4\r\nWiki\r\n", Malformed::ChunkLine),
            (b"-4\r\n", Malformed::ChunkLine),
            (b"4\n", Malformed::BareLineFeed),
            (b"4\r\nWiki\n", Malformed::ChunkEnd),
            (b"4\r\nWikiX\r\n", Malformed::ChunkEnd),
            (b"4\rx\n", Malformed::BareCarriageReturn),
            (b"4\rx", Malformed::BareCarriageReturn),
            (b"4;a\r=b\r\n", Malformed::BareCarriageReturn),
            (b"4;\r\nWiki\r\n", Malformed::ChunkLine),
            (b"4;a=\r\nWiki\r\n", Malformed::ChunkLine),
            (b"4;a=\"b\r\nWiki\r\n", Malformed::ChunkLine),
            (b"4;a=\"b\x01\"\r\nWiki\r\n", Malformed::ChunkLine),
            (b"4;a=b c\r\nWiki\r\n", Malformed::ChunkLine),
            (b"4;=b\r\nWiki\r\n", Malformed::ChunkLine),
            (b"00000000000000001\r\n", Malformed::ChunkSize),
            (b"00000000000000001", Malformed::ChunkSize),
            (b"0\r\nX: y\n\r\n", Malformed::BareLineFeed),
            (b"0\r\nX: y\r\n\n", Malformed::BareLineFeed),
            (b"0\r\nX: y\rz\r\n\r\n", Malformed::BareCarriageReturn),
            (
                b"0\r\n X: y\r\n\r\n",
                Malformed::Trailers(Error::Folded { line: 1 }),
            ),
            (
                b"0\r\nX y\r\n\r\n",
                Malformed::Trailers(Error::FieldLine { line: 1 }),
            ),
            (
                b"0\r\nContent-Length: 4\r\n\r\n",
                Malformed::Untrailed {
                    name: "Content-Length",
                },
            ),
            (
                b"0\r\nX: y\r\nhost: a.test\r\n\r\n",
                Malformed::Untrailed { name: "Host" },
            ),
        ] {
            let refused =
                whole(Delimitation::Framed(Framing::Chunked), input).map(|(content, _, _)| content);
            assert_eq!(refused, Err(why), "{:?}", String::from_utf8_lossy(input));
        }
        // Refused once, refused for good.
        let mut decoder = Decoder::new(Delimitation::Framed(Framing::Chunked), LIMITS);
        assert_eq!(decoder.read(b"x\r\n"), Err(Malformed::ChunkLine));
        assert_eq!(decoder.read(b"4\r\nWiki\r\n"), Err(Malformed::ChunkLine));
    }

    /// Verifies: M0.611. Technique: partition. Oracle: specification.
    ///
    /// A chunk's line is refused for the same fault whether its bytes come
    /// at once or apart (RFC 9112 sections 2.2 and 7.1). The classes are
    /// pairs of faults in one line -- a carriage return alone before a line
    /// feed alone, a size of too many digits before either, a carriage
    /// return alone before too many digits -- with the fuzz target
    /// `frame_link_response`'s first crash (2026-12-29), `0\rd\n`, refused
    /// for a line feed alone whole and for a carriage return alone in
    /// transfers of four. Each is refused for the fault its first bytes
    /// show, read whole and a byte at a time.
    #[test]
    fn a_chunk_s_line_is_refused_for_the_fault_its_first_bytes_show() {
        let trickled = |input: &[u8]| -> Result<bool, Malformed> {
            let mut decoder = Decoder::new(Delimitation::Framed(Framing::Chunked), LIMITS);
            let (mut held, mut at) = (Vec::new(), 0);
            for &byte in input {
                held.push(byte);
                loop {
                    let taken = decoder.read(&held[at..])?.taken;
                    at += taken;
                    if taken == 0 {
                        break;
                    }
                }
            }
            Ok(decoder.ended())
        };
        for (input, why) in [
            (&b"0\rd\n"[..], Malformed::BareCarriageReturn),
            (b"4\rx\n", Malformed::BareCarriageReturn),
            (b"4;a\rb\n", Malformed::BareCarriageReturn),
            (b"00000000000000001\n", Malformed::ChunkSize),
            (b"00000000000000001\rx\n", Malformed::ChunkSize),
            (b"0000000000000000\rx1\n", Malformed::BareCarriageReturn),
        ] {
            let said = String::from_utf8_lossy(input);
            assert_eq!(
                whole(Delimitation::Framed(Framing::Chunked), input).map(|_| ()),
                Err(why),
                "{said:?} whole"
            );
            assert_eq!(trickled(input), Err(why), "{said:?} a byte at a time");
        }
        assert_eq!(
            trickled(b"4\r\nWiki\r\n0\r\n\r\n"),
            Ok(true),
            "a body of one chunk, a byte at a time"
        );
    }

    /// Verifies: REQ-HTTP-14, REQ-HTTP-11, REQ-HTTP-12. Technique: boundary.
    /// Oracle: specification.
    #[test]
    fn the_limits_hold_at_their_boundaries() {
        let limits = MessageLimits {
            length: 8,
            extension: 6,
            trailers: 12,
            ..LIMITS
        };
        let read = |input: &[u8]| {
            let mut decoder = Decoder::new(Delimitation::Framed(Framing::Chunked), limits);
            let mut at = 0;
            loop {
                let piece = decoder.read(&input[at..])?;
                at += piece.taken;
                if piece.taken == 0 {
                    return Ok(decoder.ended());
                }
            }
        };
        // Content: eight bytes read, nine refused as the chunk that would
        // pass the limit is announced.
        assert_eq!(read(b"8\r\n12345678\r\n0\r\n\r\n"), Ok(true));
        assert_eq!(
            read(b"4\r\n1234\r\n5\r\n"),
            Err(Malformed::Long { most: 8 })
        );
        assert_eq!(
            read(b"ffffffffffffffff\r\n"),
            Err(Malformed::Long { most: 8 })
        );
        // Extensions: six bytes over the whole content, a seventh refused,
        // and a line that cannot end within the limit refused before its
        // end comes.
        assert_eq!(
            read(b"1;a=b\r\nx\r\n0;\x20c\r\n\r\n"),
            Err(Malformed::Extensions { most: 6 })
        );
        assert_eq!(read(b"1;a=bb\r\nx\r\n0\r\n\r\n"), Ok(true));
        assert_eq!(read(b"1;a=b\r\nx\r\n1;c\r\n"), Ok(false));
        assert_eq!(
            read(b"1;a=b\r\nx\r\n1;cc\r\n"),
            Err(Malformed::Extensions { most: 6 })
        );
        assert_eq!(
            read(b"1;aaaaaaaaaaaaaaaaaaaaaaaa"),
            Err(Malformed::Extensions { most: 6 })
        );
        // The same line, whole with its end: judged on its beginning alone,
        // as it was before its end came -- never a bare carriage return.
        assert_eq!(
            read(b"1;aaaaaaaaaaaaaaaaaaaaaaaa\r\nx\r\n"),
            Err(Malformed::Extensions { most: 6 })
        );
        // Trailers: twelve bytes, the empty line counted.
        assert_eq!(read(b"0\r\nA: 12345\r\n\r\n"), Ok(true));
        assert!(matches!(
            read(b"0\r\nA: 123456\r\n\r\n"),
            Err(Malformed::Trailers(
                Error::Long { .. } | Error::Large { .. }
            ))
        ));
    }

    /// Verifies: REQ-HTTP-9. Technique: partition. Oracle: specification.
    #[test]
    fn a_content_to_the_close_ends_there_and_no_other_does() {
        let (content, taken, mut decoder) =
            whole(Delimitation::Close, b"all of it").expect("a content");
        assert_eq!(
            (content.as_slice(), taken, decoder.ended()),
            (&b"all of it"[..], 9, false)
        );
        assert_eq!(decoder.close(), Ok(()));
        assert!(decoder.ended());
        for delimitation in [
            Delimitation::Framed(Framing::Length(4)),
            Delimitation::Framed(Framing::Chunked),
        ] {
            let mut decoder = Decoder::new(delimitation, LIMITS);
            assert_eq!(decoder.close(), Err(Malformed::Truncated));
            assert_eq!(decoder.read(b"more"), Err(Malformed::Truncated));
        }
        let mut ended = Decoder::new(Delimitation::Framed(Framing::Empty), LIMITS);
        assert_eq!(ended.close(), Ok(()));
    }

    /// Verifies: REQ-HTTP-11. Technique: syntax. Oracle: specification.
    #[test]
    fn chunk_extensions_are_held_to_their_grammar() {
        for good in [
            &b""[..],
            b";a",
            b" ; a = b",
            b";a=\"\"",
            b";a=\"\\\"\";b",
            b";a;b=c",
        ] {
            assert!(extended(good), "{:?}", String::from_utf8_lossy(good));
        }
        for bad in [
            &b";"[..],
            b"a",
            b" ",
            b";a ",
            b";a=b\t",
            b";a=",
            b";a=\"",
            b";a=\"\\",
            b";a=b;",
            b";a=\"b\"c",
        ] {
            assert!(!extended(bad), "{:?}", String::from_utf8_lossy(bad));
        }
    }

    /// Verifies: REQ-HTTP-13, REQ-HTTP-12. Technique: partition.
    /// Oracle: relation (the written content reads back whole).
    #[test]
    fn content_is_written_as_its_framing_frames_it_and_reads_back() {
        let mut out = Vec::new();
        let mut chunked = Encoder::new(Framing::Chunked);
        chunked.write(b"Wiki", &mut out).expect("a chunk");
        chunked.write(b"", &mut out).expect("nothing");
        chunked.write(&[b'p'; 26], &mut out).expect("a chunk");
        let trailers = Fields::default()
            .with("Expires", "never")
            .expect("a trailer");
        chunked.finish(&trailers, &mut out).expect("its end");
        let expected = [
            &b"4\r\nWiki\r\n1a\r\n"[..],
            &[b'p'; 26],
            b"\r\n0\r\nExpires: never\r\n\r\n",
        ]
        .concat();
        assert_eq!(out, expected);
        let (content, taken, decoder) =
            whole(Delimitation::Framed(Framing::Chunked), &out).expect("it reads back");
        assert_eq!(
            (content.len(), taken, decoder.trailers()),
            (30, out.len(), &trailers)
        );

        let mut out = Vec::new();
        let mut length = Encoder::new(Framing::Length(5));
        length.write(b"hel", &mut out).expect("part");
        assert_eq!(
            length.write(b"lo!", &mut out),
            Err(Unwritten::Excess { length: 5 })
        );
        length.write(b"lo", &mut out).expect("the rest");
        length
            .finish(&Fields::default(), &mut out)
            .expect("its end");
        assert_eq!(out, b"hello");
        let mut short = Encoder::new(Framing::Length(5));
        short.write(b"hel", &mut out).expect("part");
        assert_eq!(
            short.finish(&Fields::default(), &mut out),
            Err(Unwritten::Short { left: 2 })
        );
        let whole = Encoder::new(Framing::Length(0));
        assert_eq!(whole.finish(&trailers, &mut out), Err(Unwritten::Trailers));
        let empty = Encoder::new(Framing::Empty);
        assert_eq!(empty.finish(&Fields::default(), &mut out), Ok(()));
        let framing = Fields::default()
            .with("Transfer-Encoding", "chunked")
            .expect("a field");
        let mut written = Vec::new();
        assert_eq!(
            Encoder::new(Framing::Chunked).finish(&framing, &mut written),
            Err(Unwritten::Untrailed {
                name: "Transfer-Encoding",
            })
        );
        assert_eq!(written, b"");
    }

    /// Verifies: REQ-HTTP-11, REQ-HTTP-13. Technique: boundary. Oracle: specification.
    #[test]
    fn a_size_is_written_in_its_fewest_hexadecimal_digits() {
        for (value, written) in [
            (0, "0"),
            (9, "9"),
            (10, "a"),
            (0x2800, "2800"),
            (u64::MAX, "ffffffffffffffff"),
        ] {
            let mut out = Vec::new();
            write_hexadecimal(&mut out, value);
            assert_eq!(out, written.as_bytes());
        }
    }

    /// Verifies: REQ-HTTP-31. Technique: partition. Oracle: specification.
    #[test]
    fn every_refusal_names_what() {
        for why in [
            Malformed::ChunkLine,
            Malformed::ChunkSize,
            Malformed::ChunkEnd,
            Malformed::BareLineFeed,
            Malformed::BareCarriageReturn,
            Malformed::Extensions { most: 1 },
            Malformed::Long { most: 1 },
            Malformed::Trailers(Error::Folded { line: 1 }),
            Malformed::Untrailed { name: "Host" },
            Malformed::Truncated,
        ] {
            let said = why.to_string();
            assert!(said.starts_with("a ") || said.starts_with("the "), "{said}");
        }
        for why in [
            Unwritten::Excess { length: 1 },
            Unwritten::Short { left: 1 },
            Unwritten::Trailers,
            Unwritten::Untrailed { name: "Host" },
        ] {
            let said = why.to_string();
            assert!(
                said.starts_with("the ") || said.starts_with("trailers"),
                "{said}"
            );
        }
    }
}
