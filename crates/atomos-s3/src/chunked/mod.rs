// SPDX-License-Identifier: Apache-2.0

//! Follows `s3s-chunked`: `crates/s3s-chunked/src/decoder.rs`,
//! `crates/s3s-chunked/src/limits.rs`, `crates/s3s-chunked/src/error.rs`; a
//! decoder that does no input or output.
//!
//! An `aws-chunked` body, decoded as its bytes arrive: S3's streaming
//! upload, a body of chunks each with its size, then a completion chunk of
//! none, then -- in the forms that have one -- a trailer of headers. The
//! caller pushes whatever bytes it has, in pieces of any size, and the
//! decoder hands on the body's own bytes as they are known good. What it
//! follows holds s3s pull request 895 (the signed chunk's buffer bounded),
//! s3s pull request 953 (the unsigned trailer form of an anonymous
//! request) and s3s pull request 955 (the completion chunk required).
//!
//! The three forms served are those `x-amz-content-sha256` names
//! ([`Streaming`]): `STREAMING-AWS4-HMAC-SHA256-PAYLOAD`,
//! `...-PAYLOAD-TRAILER` and `STREAMING-UNSIGNED-PAYLOAD-TRAILER`, the last
//! also where the request is anonymous (s3s pull request 953). The forms
//! signed with ECDSA are not served: the signature module refuses them
//! before a body is read.
//!
//! What it guarantees:
//!
//! - **No byte of a signed chunk before its signature held.** A signed
//!   chunk is held in one buffer until its CRLF has come and its signature,
//!   made over the one before it from the request's own
//!   ([`Seed`]), is the one it carries; a chain
//!   broken at any chunk is refused before that chunk's bytes are handed
//!   on. The trailer's headers are given out only after its signature held.
//! - **Memory bounded by the limit, not by the stream** (s3s pull request
//!   895). A signed
//!   chunk's declared size is held to [`Limits`] when its size line is
//!   read, before a byte of it is held, so a chunk sent a byte at a time
//!   never makes the buffer larger than its declared size; a size line is
//!   held in a fixed array of its longest length, and the trailer to its
//!   bound. An unsigned chunk is handed on as it arrives and held nowhere.
//! - **The declared length, exactly.** A chunk that would make the body
//!   longer than `x-amz-decoded-content-length` is refused at its size line;
//!   the completion chunk is refused where the body is shorter
//!   (s3s pull request 955), and
//!   a body without its completion chunk is [`Error::Incomplete`].
//! - **The trailer the request signed.** A trailer is exactly the headers
//!   `x-amz-trailer` names -- a header the request signed, so that no
//!   header of the trailer is bound to nothing it signed: one it does not
//!   name, and one it names that is not there, are refused, and where it
//!   names none the body ends at its completion chunk. A trailer for a form
//!   without one is refused when the decoder is made.
//! - **One form.** A signature in an unsigned body, a chunk without one in
//!   a signed body, CRLF anywhere it is not exact, and a byte after the
//!   body's end are refused. The empty line that closes the body may be
//!   left out at the input's end alone, as s3s-chunked's decoder, which
//!   reads its trailer to the end of the stream, takes a body without it.
//! - **Fail-stop.** After a refusal every call is refused.

mod chain;
mod line;
mod trailer;

use atomos_http::Fields;

use crate::chunked::chain::Links;
use crate::chunked::line::SizeLine;
use crate::signature::{Seed, Streaming};

/// The bytes of a signed chunk held by default: 8 MiB. Every SDK the
/// survey of Part I §2 read signs chunks of 64 KiB to 1 MiB; eight times
/// the largest leaves room, and a connection's worst case stays small.
pub const SIGNED_CHUNK: usize = 8 * 1024 * 1024;

/// The most bytes of a signed chunk any configuration holds: 16 MiB, the
/// top of the range roadmap row M23.1 sets.
pub const MOST_SIGNED_CHUNK: usize = 16 * 1024 * 1024;

/// What a body may make its decoder hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// The most bytes of a signed chunk.
    signed_chunk: usize,
    /// The most bytes of the trailer section, its lines' CRLF counted.
    trailer_bytes: usize,
    /// The most headers of the trailer, its signature not counted.
    trailer_headers: usize,
}

impl Limits {
    /// The limits a body is decoded under unless the service says others:
    /// signed chunks of [`SIGNED_CHUNK`], and a trailer of 4 KiB and eight
    /// headers -- a trailer carries a checksum, and S3 knows six.
    pub const DEFAULT: Self = Self {
        signed_chunk: SIGNED_CHUNK,
        trailer_bytes: 4 * 1024,
        trailer_headers: 8,
    };

    /// These limits with signed chunks of at most `bytes`.
    ///
    /// # Errors
    ///
    /// [`Error::Limit`] where `bytes` is none or more than
    /// [`MOST_SIGNED_CHUNK`].
    pub fn with_signed_chunk(self, bytes: usize) -> Result<Self, Error> {
        if bytes == 0 || bytes > MOST_SIGNED_CHUNK {
            return Err(Error::Limit { bytes });
        }
        Ok(Self {
            signed_chunk: bytes,
            ..self
        })
    }

    /// The most bytes of a signed chunk.
    #[must_use]
    pub fn signed_chunk(&self) -> usize {
        self.signed_chunk
    }
}

atomos_error::error! {
    /// Why a body was refused.
    #[derive(Debug)]
    pub enum Error {
        /// A decoder asked for with a chain where the form is unsigned, or
        /// without one where it is signed.
        #[error("a body of {} is decoded with a chain where it is signed and without one where it is not", form.word())]
        Chain {
            /// The form.
            form: Streaming,
        },
        /// A trailer declared for a form that has none.
        #[error("a body of {} declares a trailer, which its form has not", form.word())]
        DeclaredTrailer {
            /// The form.
            form: Streaming,
        },
        /// A declared trailer name that is no lower-case header name, a name
        /// declared twice, or the trailer's signature.
        #[error(
            "x-amz-trailer declares {name}, which is no lower-case header name, a name declared twice, or the trailer's signature"
        )]
        Declaration {
            /// The name.
            name: String,
        },
        /// A limit was asked for that no body is decoded under.
        #[error("a signed chunk may be held up to {MOST_SIGNED_CHUNK} bytes, not {bytes}")]
        Limit {
            /// The bytes asked for.
            bytes: usize,
        },
        /// A size line is not a size in hexadecimal, with a chunk's signature
        /// at most, ended by CRLF.
        #[error(
            "a chunk's size line is not a size in hexadecimal and at most its signature, ended by CRLF"
        )]
        SizeLine,
        /// A chunk without its signature in a signed body.
        #[error("a chunk of a signed body carries no signature")]
        MissingChunkSignature,
        /// A chunk's signature in an unsigned body, which nothing could verify.
        #[error("a chunk of an unsigned body carries a signature")]
        UnexpectedChunkSignature,
        /// A signed chunk larger than the limit.
        #[error("a signed chunk of {declared} bytes is larger than the {most} bytes one may be")]
        ChunkSize {
            /// Its declared size.
            declared: u64,
            /// The limit.
            most: usize,
        },
        /// A chunk that makes the body longer than declared.
        #[error(
            "a chunk of {declared} bytes makes the body longer than the {remaining} bytes it has left of its declared length"
        )]
        Longer {
            /// The chunk's declared size.
            declared: u64,
            /// What the declared length has left.
            remaining: u64,
        },
        /// The completion chunk before the declared length came.
        #[error("the body ends {remaining} bytes short of its declared length")]
        Shorter {
            /// What the declared length has left.
            remaining: u64,
        },
        /// A chunk's data not followed by CRLF.
        #[error("a chunk's data is not followed by CRLF")]
        ChunkEnd,
        /// A chunk whose signature did not hold.
        #[error("chunk {chunk}'s signature does not hold")]
        ChunkSignature {
            /// The chunk's place in the body, the first at 0.
            chunk: u64,
        },
        /// The key would not sign.
        #[error("the key would not sign a chunk")]
        Signing {
            /// Why.
            #[from]
            why: crate::signature::Unkeyed,
        },
        /// A trailer line that is no header.
        #[error("a trailer line is no header of a name and a value of visible ASCII, ended by CRLF")]
        Trailer,
        /// A trailer header given twice.
        #[error("the trailer gives {name} twice")]
        DuplicateTrailer {
            /// Its name.
            name: String,
        },
        /// More trailer headers than the limit.
        #[error("the trailer has more than the {most} headers it may have")]
        TrailerHeaders {
            /// The limit.
            most: usize,
        },
        /// A trailer section longer than the limit.
        #[error("the trailer is longer than the {most} bytes it may be")]
        TrailerSize {
            /// The limit.
            most: usize,
        },
        /// A trailer where the request declares none.
        #[error("the body has a trailer its request declares none of")]
        UnexpectedTrailer,
        /// A trailer header the request does not declare.
        #[error("the trailer gives {name}, which x-amz-trailer does not declare")]
        UndeclaredTrailer {
            /// Its name.
            name: String,
        },
        /// A declared trailer header the trailer does not give.
        #[error("the trailer lacks {name}, which x-amz-trailer declares")]
        MissingTrailer {
            /// Its name.
            name: String,
        },
        /// A signed trailer without its signature.
        #[error("the trailer carries no x-amz-trailer-signature")]
        UnsignedTrailer,
        /// A trailer signature in an unsigned body.
        #[error("the trailer of an unsigned body carries a signature")]
        SignedTrailer,
        /// A trailer whose signature did not hold.
        #[error("the trailer's signature does not hold")]
        TrailerSignature,
        /// A byte after the body's end.
        #[error("bytes follow the body's end")]
        AfterEnd,
        /// The input ended before the body did.
        #[error("the input ends before the body does")]
        Incomplete,
        /// A call after a refusal.
        #[error("the body was refused before")]
        Stopped,
    }
}

/// Where in the body the decoder is.
#[derive(Debug)]
enum Phase {
    /// Reading a size line: `length` bytes of it in `held`.
    Line {
        /// The line so far.
        held: [u8; line::LONGEST],
        /// How many bytes of `held` are the line's.
        length: usize,
    },
    /// Reading a chunk's data.
    Data {
        /// Its bytes still to come.
        remaining: u64,
        /// Its signature, in a signed body.
        signature: Option<crate::signature::Signature>,
    },
    /// Reading the CRLF after a chunk's data: `seen` bytes of it so far.
    DataEnd {
        /// How many of CR and LF have come.
        seen: u8,
        /// The chunk's signature, in a signed body.
        signature: Option<crate::signature::Signature>,
    },
    /// Reading the trailer section, up to the empty line that ends it.
    Trailer,
    /// The body has ended; its trailer is here.
    Ended(Fields),
    /// The body was refused.
    Refused,
}

/// A decoder of one `aws-chunked` body.
#[derive(Debug)]
pub struct Decoder {
    /// The chain, in a signed body.
    links: Option<Links>,
    /// The trailer's headers the request declares, in `x-amz-trailer`:
    /// exactly these, none where it declares none.
    declared: Vec<String>,
    /// The limits.
    limits: Limits,
    /// What the declared length has left, the chunks read so far counted.
    remaining: u64,
    /// How many chunks have been read.
    chunks: u64,
    /// Where it is.
    phase: Phase,
    /// The signed chunk held until its signature holds.
    held: Vec<u8>,
    /// The trailer section so far.
    section: Vec<u8>,
}

impl Decoder {
    /// A decoder of a body of `form`, whose `x-amz-decoded-content-length`
    /// is `decoded_length`, along the chain from `seed` where the form is
    /// signed, ending in a trailer of exactly the headers `trailers` names
    /// -- `x-amz-trailer`'s names, in lower case -- where it names any, and
    /// at its completion chunk where it names none.
    ///
    /// # Errors
    ///
    /// [`Error::Chain`] where `seed` is given for an unsigned form, or not
    /// for a signed one; [`Error::DeclaredTrailer`] where `trailers` names
    /// a header for a form without a trailer; [`Error::Declaration`] for a
    /// name that is no lower-case header name, is named twice or is
    /// `x-amz-trailer-signature`; and [`Error::TrailerHeaders`] for more
    /// names than `limits` allow.
    pub fn new(
        form: Streaming,
        seed: Option<Seed>,
        decoded_length: u64,
        trailers: Vec<String>,
        limits: Limits,
    ) -> Result<Self, Error> {
        if seed.is_some() != form.signed() {
            return Err(Error::Chain { form });
        }
        if !form.trailed() && !trailers.is_empty() {
            return Err(Error::DeclaredTrailer { form });
        }
        if trailers.len() > limits.trailer_headers {
            return Err(Error::TrailerHeaders {
                most: limits.trailer_headers,
            });
        }
        for (at, name) in trailers.iter().enumerate() {
            if !crate::signature::declarable(name) || trailers[..at].contains(name) {
                return Err(Error::Declaration { name: name.clone() });
            }
        }
        Ok(Self {
            links: seed.map(Links::new),
            declared: trailers,
            limits,
            remaining: decoded_length,
            chunks: 0,
            phase: Self::line(),
            held: Vec::new(),
            section: Vec::new(),
        })
    }

    /// The bytes the decoder has room for to hold a signed chunk until its
    /// signature holds: never more than the largest chunk declared, and so
    /// never more than [`Limits::signed_chunk`].
    #[must_use]
    pub fn held(&self) -> usize {
        self.held.capacity()
    }

    /// `input`, the body's next bytes, decoded: each piece of the body's
    /// own bytes known good handed to `deliver`, in order.
    ///
    /// # Errors
    ///
    /// The [`Error`] the body is refused with; after it, [`Error::Stopped`].
    pub fn push(&mut self, input: &[u8], deliver: &mut impl FnMut(&[u8])) -> Result<(), Error> {
        let pushed = self.decode(input, deliver);
        if pushed.is_err() {
            self.phase = Phase::Refused;
            self.held = Vec::new();
            self.section = Vec::new();
        }
        pushed
    }

    /// The end of the input: the trailer's headers where the body ended,
    /// none in a form without a trailer. The empty line that ends the
    /// trailer section may be what the input leaves out, as s3s-chunked's
    /// decoder takes a body that ends after its last line: nothing is lost by it,
    /// and nothing made ambiguous.
    ///
    /// # Errors
    ///
    /// [`Error::Incomplete`] where the body has not ended, the trailer's
    /// refusal where it ends with the input, and [`Error::Stopped`] where
    /// the body was refused.
    pub fn finish(self) -> Result<Fields, Error> {
        match self.phase {
            Phase::Ended(trailer) => Ok(trailer),
            Phase::Refused => Err(Error::Stopped),
            Phase::Trailer if self.section.is_empty() || self.section.ends_with(b"\r\n") => {
                self.judged(&self.section)
            }
            _ => Err(Error::Incomplete),
        }
    }

    /// The phase of a size line not yet begun.
    fn line() -> Phase {
        Phase::Line {
            held: [0; line::LONGEST],
            length: 0,
        }
    }

    /// `input` decoded, whatever phase it begins in.
    fn decode(&mut self, mut input: &[u8], deliver: &mut impl FnMut(&[u8])) -> Result<(), Error> {
        while let Some(&byte) = input.first() {
            match &mut self.phase {
                Phase::Line { held, length } => {
                    if *length == line::LONGEST {
                        return Err(Error::SizeLine);
                    }
                    held[*length] = byte;
                    *length += 1;
                    input = &input[1..];
                    if byte == b'\n' {
                        let read = line::read(&held[..*length])?;
                        self.chunk(read)?;
                    }
                }
                Phase::Data {
                    remaining,
                    signature,
                } => {
                    let take = usize::try_from(*remaining)
                        .unwrap_or(usize::MAX)
                        .min(input.len());
                    let (data, rest) = input.split_at(take);
                    input = rest;
                    if signature.is_some() {
                        self.held.extend_from_slice(data);
                    } else {
                        deliver(data);
                    }
                    *remaining -= take as u64;
                    if *remaining == 0 {
                        self.phase = Phase::DataEnd {
                            seen: 0,
                            signature: signature.take(),
                        };
                    }
                }
                Phase::DataEnd { seen, signature } => {
                    if byte != b"\r\n"[usize::from(*seen)] {
                        return Err(Error::ChunkEnd);
                    }
                    input = &input[1..];
                    *seen += 1;
                    if *seen == 2 {
                        if let (Some(signature), Some(links)) = (signature.take(), &mut self.links)
                        {
                            links.chunk(self.chunks, &self.held, &signature)?;
                            deliver(&self.held);
                            self.held.clear();
                        }
                        self.chunks += 1;
                        self.phase = Self::line();
                    }
                }
                Phase::Trailer => {
                    if self.section.len() == self.limits.trailer_bytes {
                        return Err(Error::TrailerSize {
                            most: self.limits.trailer_bytes,
                        });
                    }
                    self.section.push(byte);
                    input = &input[1..];
                    if self.section.ends_with(b"\n") {
                        self.trailer_line()?;
                    }
                }
                Phase::Ended(_) => return Err(Error::AfterEnd),
                Phase::Refused => return Err(Error::Stopped),
            }
        }
        if matches!(self.phase, Phase::Refused) {
            return Err(Error::Stopped);
        }
        Ok(())
    }

    /// The chunk whose size line is `read`: its data next, or, for the
    /// completion chunk, the trailer section.
    fn chunk(&mut self, read: SizeLine) -> Result<(), Error> {
        let SizeLine { size, signature } = read;
        match (signature.is_some(), self.links.is_some()) {
            (false, true) => return Err(Error::MissingChunkSignature),
            (true, false) => return Err(Error::UnexpectedChunkSignature),
            _ => {}
        }
        if size == 0 {
            if self.remaining != 0 {
                return Err(Error::Shorter {
                    remaining: self.remaining,
                });
            }
            if let (Some(signature), Some(links)) = (signature, &mut self.links) {
                links.chunk(self.chunks, &[], &signature)?;
            }
            self.chunks += 1;
            self.phase = Phase::Trailer;
            return Ok(());
        }
        if size > self.remaining {
            return Err(Error::Longer {
                declared: size,
                remaining: self.remaining,
            });
        }
        if signature.is_some() {
            let most = self.limits.signed_chunk;
            let fits = usize::try_from(size).ok().filter(|&bytes| bytes <= most);
            let Some(bytes) = fits else {
                return Err(Error::ChunkSize {
                    declared: size,
                    most,
                });
            };
            // Room for the declared chunk, and no more: what a chunk sent a
            // byte at a time cannot grow (s3s pull request 895).
            self.held.reserve_exact(bytes);
        }
        self.remaining -= size;
        self.phase = Phase::Data {
            remaining: size,
            signature,
        };
        Ok(())
    }

    /// The trailer section's line just ended: the section's end where it
    /// is empty, else one header more.
    fn trailer_line(&mut self) -> Result<(), Error> {
        let Some(lines) = self.section.strip_suffix(b"\r\n") else {
            return Err(Error::Trailer);
        };
        if lines.is_empty() || lines.ends_with(b"\r\n") {
            let trailer = self.judged(lines)?;
            self.section = Vec::new();
            self.phase = Phase::Ended(trailer);
        } else if self.declared.is_empty() {
            return Err(Error::UnexpectedTrailer);
        }
        Ok(())
    }

    /// The trailer section whose header lines are `lines`, judged by the
    /// form and the declaration: its headers where it holds.
    fn judged(&self, lines: &[u8]) -> Result<Fields, Error> {
        let section = trailer::read(lines, &self.declared)?;
        if self.declared.is_empty() {
            // Any header line was refused as it ended: none is here, and
            // no signature is asked for a trailer that is not.
            return Ok(section.headers);
        }
        match (&self.links, section.signature) {
            (Some(chain), Some(signature)) => chain.trailer(&section.canonical, &signature)?,
            (Some(_), None) => return Err(Error::UnsignedTrailer),
            (None, Some(_)) => return Err(Error::SignedTrailer),
            (None, None) => {}
        }
        Ok(section.headers)
    }
}

#[cfg(test)]
mod tests;
