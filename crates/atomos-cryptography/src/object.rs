// SPDX-License-Identifier: Apache-2.0

//! The seal of an object too large to hold at once ([`policy::OBJECT_SEAL`]):
//! the STREAM construction of Hoang, Reyhanitabar, Rogaway and Vizar
//! ("Online Authenticated-Encryption and its Nonce-Reuse
//! Misuse-Resistance", CRYPTO 2015) over AES-256-GCM, under a key drawn for
//! the object alone, which comes back wrapped under the caller's key by
//! [`crate::seal`], bound to the object's name.
//!
//! **The frame.** A sealed object is its segments and nothing else. Each
//! holds [`SEGMENT`] bytes of the object -- the last from none to
//! [`SEGMENT`], and none only where the object is empty -- sealed, with its
//! [`TAG`] after it, under a nonce that is the segment's number, big-endian
//! in the nonce's first eleven bytes, and in its twelfth 1 for the object's
//! last segment and 0 for every other. There is no header: the nonce prefix
//! STREAM puts before the number is a constant where a key seals one object
//! alone, and the wrapped key is the caller's to keep -- beside the object,
//! or in a row, where a new caller's key wraps it again
//! ([`Unwrapped::wrap`]) while the object's bytes stay as they are. So an
//! object's sealed length says how long it is ([`Layout`]), and a part of it
//! is opened from the segments that hold it alone ([`Span`]).
//!
//! **What is refused.** A segment opens only at its own place and with its
//! own flag, under its own object's key: a changed byte, a segment dropped,
//! moved, repeated or taken from another object, an object cut at a
//! segment's end or extended past its last, opens nothing from the changed
//! segment on, and no byte of a segment is handed out before its tag is
//! checked ([`Opener`]).
//!
//! **Why each key is the object's own.** It is drawn from the private
//! generator inside [`Sealer::new`] and leaves this module only wrapped: no
//! caller can seal two objects under one key, so no nonce comes up twice
//! under a key -- the one thing GCM asks, and the reason the policy's
//! one-time AEAD is the cipher here rather than the long-lived seal's
//! AES-256-GCM-SIV (measurement 0335).

use std::fmt;
use std::io::{self, Read, Write};
use std::ops::Range;

use atomos_openssl::cipher::Cipher;
use atomos_openssl::cipher_ctx::CipherCtx;
use atomos_openssl::error::ErrorStack;
use atomos_secret::{KEY, Key};

use crate::seal::Shut;
use crate::{policy, random, seal};

/// The cipher each segment is sealed with, as OpenSSL fetches it: the
/// policy's.
pub const CIPHER: &str = policy::OBJECT_SEAL.aead.word();

/// How many bytes of the object a segment holds, the last excepted: the
/// policy's.
pub const SEGMENT: usize = policy::OBJECT_SEAL.segment;

/// How long a segment's nonce is, in bytes: the policy's.
pub const NONCE: usize = policy::OBJECT_SEAL.nonce;

/// How long a segment's tag is, in bytes, after its sealed bytes: the
/// policy's.
pub const TAG: usize = policy::OBJECT_SEAL.tag;

/// How long a whole segment is, sealed: its bytes and its tag.
pub const SEALED_SEGMENT: usize = SEGMENT + TAG;

/// How long an object's key is, wrapped: the seal's nonce, the key and the
/// seal's tag.
pub const WRAPPED: usize = seal::NONCE + KEY + seal::TAG;

// The object's key is the cipher's, and the segment's number and its flag
// fit the nonce: a policy that said otherwise would not build.
const _: () = assert!(policy::OBJECT_SEAL.aead.key() == KEY);
const _: () = assert!(NONCE == NUMBER + 1 && NUMBER >= 8);

// The cipher fetched is the policy's: a policy that named another would not
// build, rather than seal with one it does not name.
const _: () = assert!(matches!(policy::OBJECT_SEAL.aead, policy::Aead::Aes256Gcm));

/// How many of the nonce's bytes number the segment, of which the last
/// eight are a `u64`'s and the rest zeros.
const NUMBER: usize = 11;

/// [`SEGMENT`], as an object's lengths are counted.
const SEGMENT_BYTES: u64 = SEGMENT as u64;

/// [`TAG`], as an object's lengths are counted.
const TAG_BYTES: u64 = TAG as u64;

/// [`SEALED_SEGMENT`], as an object's lengths are counted.
const SEALED_BYTES: u64 = SEALED_SEGMENT as u64;

atomos_error::error! {
    /// Why an object was not sealed, or no opener was made for it: this
    /// machine's failures, never the object's. An object that does not open is
    /// refused by the opener as it reads ([`Opener`]).
    #[derive(Debug)]
    pub enum Error {
        /// The OpenSSL linked has not the policy's cipher.
        #[error("this OpenSSL has no {cipher}: {why}", cipher = CIPHER)]
        Uncipherable {
            /// What OpenSSL said.
            why: crate::Refused,
        },
        /// No key could be drawn for the object.
        #[error(transparent)]
        Unrandom(#[from] random::Unavailable),
        /// The object's key could not be wrapped under the caller's.
        #[error("the object's key could not be wrapped")]
        Wrap(#[from] seal::Error),
        /// OpenSSL would not ready its cipher under the object's key.
        #[error("the cipher could not be keyed with the object's key")]
        Unkeyed,
        /// The cipher refused a segment.
        #[error("the object could not be sealed")]
        Unsealed,
        /// An earlier write failed, so what was written is not the object whole,
        /// and nothing more is sealed.
        #[error("an earlier write failed, and the object is not sealed whole")]
        Broken,
    }
}

/// The nonce of the segment `number`: the number, big-endian in the
/// nonce's first [`NUMBER`] bytes, and in its last whether the segment is
/// the object's last.
fn nonce(number: u64, last: bool) -> [u8; NONCE] {
    let mut nonce = [0u8; NONCE];
    nonce[NUMBER - 8..NUMBER].copy_from_slice(&number.to_be_bytes());
    nonce[NUMBER] = u8::from(last);
    nonce
}

/// AES-256-GCM, the policy's ([`policy::OBJECT_SEAL`]), as the assertion
/// above holds it.
fn cipher() -> Result<Cipher, Error> {
    Cipher::aes_256_gcm().map_err(|why| Error::Uncipherable { why: why.into() })
}

/// An object's key, ready for its segments: OpenSSL's context, keyed once,
/// and given each segment's nonce.
struct Segments {
    context: CipherCtx,
    /// What the cipher's finish writes: nothing, GCM being a stream; kept
    /// so that no segment allocates.
    rest: Vec<u8>,
}

impl Segments {
    /// The context for sealing, or for opening, under `key`.
    fn keyed(key: &Key, sealing: bool) -> Result<Self, Error> {
        let cipher = cipher()?;
        let keyed = (|| {
            let mut context = CipherCtx::new()?;
            if sealing {
                context.encrypt_init(Some(&cipher), Some(key.expose_secret()), None)?;
            } else {
                context.decrypt_init(Some(&cipher), Some(key.expose_secret()), None)?;
            }
            Ok::<_, ErrorStack>(context)
        })();
        keyed
            .map(|context| Self {
                context,
                rest: Vec::with_capacity(TAG),
            })
            .map_err(|_| Error::Unkeyed)
    }

    /// `plain` sealed as the segment `number` into the start of `sealed`,
    /// its tag after it -- written into a buffer kept from segment to
    /// segment, never one made or cleared for each; how many bytes that is.
    /// `sealed` holds a tag more than `plain` at the least.
    fn seal(
        &mut self,
        number: u64,
        last: bool,
        plain: &[u8],
        sealed: &mut [u8],
    ) -> Result<usize, Error> {
        let (body, tag) = sealed.split_at_mut(plain.len());
        let done = (|| {
            self.context
                .encrypt_init(None, None, Some(&nonce(number, last)))?;
            self.context.cipher_update(plain, Some(body))?;
            self.rest.clear();
            self.context.cipher_final_vec(&mut self.rest)?;
            self.context.tag(&mut tag[..TAG])
        })();
        done.map(|()| plain.len() + TAG)
            .map_err(|_| Error::Unsealed)
    }

    /// The sealed segment `number` opened into the start of `plain`; how
    /// many bytes it holds. Where it does not open, refused, and what the
    /// cipher wrote before the tag was checked wiped, so that nothing
    /// unchecked is there to hand out.
    fn open(
        &mut self,
        number: u64,
        last: bool,
        sealed: &[u8],
        plain: &mut [u8],
    ) -> Result<usize, Shut> {
        let length = sealed.len().checked_sub(TAG).ok_or(Shut)?;
        let (body, tag) = sealed.split_at(length);
        let into = plain.get_mut(..length).ok_or(Shut)?;
        let opened = (|| {
            self.context
                .decrypt_init(None, None, Some(&nonce(number, last)))?;
            self.context.set_tag(tag)?;
            self.context.cipher_update(body, Some(&mut *into))?;
            self.rest.clear();
            self.context.cipher_final_vec(&mut self.rest)
        })();
        if opened.is_err() {
            into.fill(0);
            return Err(Shut);
        }
        Ok(length)
    }
}

/// An object being sealed, written into `W` a segment at a time.
///
/// What is written is held until a segment is full and more follows; then
/// the segment is sealed and written on. [`Sealer::finish`] seals what is
/// left as the last segment: an object never finished has no last segment,
/// and opens as cut short.
pub struct Sealer<W: Write> {
    segments: Segments,
    number: u64,
    /// The segment's bytes as written, and as sealed: a buffer of a whole
    /// sealed segment, made once.
    plain: Vec<u8>,
    sealed: Box<[u8]>,
    out: W,
    broken: bool,
}

impl<W: Write> Sealer<W> {
    /// Begin sealing an object into `out` under a key of its own, and that
    /// key, wrapped under `key` and bound to `about` -- the object's name,
    /// which it opens under alone ([`WRAPPED`] bytes, for the caller to
    /// keep).
    ///
    /// # Errors
    ///
    /// [`Error`]: no randomness, no cipher, or a wrapping refused.
    pub fn new(key: &Key, about: &[u8], out: W) -> Result<(Self, Vec<u8>), Error> {
        // Drawn into its box in its place, so that no copy is left behind.
        let mut own = Key::default();
        random::private(own.expose_secret_mut())?;
        let wrapped = seal::seal(key, own.expose_secret(), about)?;
        Ok((Self::keyed(&own, out)?, wrapped))
    }

    /// A sealer under `own`: [`Sealer::new`]'s, and the known answers'.
    fn keyed(own: &Key, out: W) -> Result<Self, Error> {
        Ok(Self {
            segments: Segments::keyed(own, true)?,
            number: 0,
            plain: Vec::with_capacity(SEGMENT),
            sealed: vec![0; SEALED_SEGMENT].into_boxed_slice(),
            out,
            broken: false,
        })
    }

    /// Seal what is left as the object's last segment, flush, and give back
    /// where it was written.
    ///
    /// # Errors
    ///
    /// The writer's error, or [`Error`] as one: the cipher refused, or an
    /// earlier write failed and the object is not whole.
    pub fn finish(mut self) -> Result<W, io::Error> {
        self.emit(true)?;
        self.out.flush()?;
        Ok(self.out)
    }

    /// Refused, once a write has failed: what reached the writer is not the
    /// object whole, and no segment after it may be sealed.
    fn whole(&self) -> Result<(), io::Error> {
        if self.broken {
            return Err(io::Error::other(Error::Broken));
        }
        Ok(())
    }

    /// Seal the buffered segment and write it on.
    fn emit(&mut self, last: bool) -> Result<(), io::Error> {
        self.whole()?;
        // Broken until it is written whole.
        self.broken = true;
        let sealed = self
            .segments
            .seal(self.number, last, &self.plain, &mut self.sealed)
            .map_err(io::Error::other)?;
        self.out.write_all(&self.sealed[..sealed])?;
        self.plain.clear();
        self.number += 1;
        self.broken = false;
        Ok(())
    }
}

impl<W: Write> Write for Sealer<W> {
    fn write(&mut self, bytes: &[u8]) -> Result<usize, io::Error> {
        self.whole()?;
        if bytes.is_empty() {
            return Ok(0);
        }
        // A full segment is sealed only now that more follows it: had the
        // object ended there, it would be the last.
        if self.plain.len() == SEGMENT {
            self.emit(false)?;
        }
        let taken = bytes.len().min(SEGMENT - self.plain.len());
        self.plain.extend_from_slice(&bytes[..taken]);
        Ok(taken)
    }

    fn flush(&mut self) -> Result<(), io::Error> {
        self.out.flush()
    }
}

impl<W: Write> fmt::Debug for Sealer<W> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Sealer")
            .field("segment", &self.number)
            .field("buffered", &self.plain.len())
            .field("broken", &self.broken)
            .finish_non_exhaustive()
    }
}

/// An object's key, unwrapped: it opens the object, whole or in part, and
/// wraps again under another key. It seals nothing: an object is sealed
/// under a key of its own ([`Sealer::new`]).
#[derive(Debug)]
pub struct Unwrapped {
    key: Key,
}

impl Unwrapped {
    /// The key [`Sealer::new`] wrapped under `key`, bound to `about`.
    ///
    /// # Errors
    ///
    /// [`Shut`]: another key, another name, a wrapping changed, or one that
    /// holds no object's key.
    pub fn new(key: &Key, wrapped: &[u8], about: &[u8]) -> Result<Self, Shut> {
        let opened = seal::unseal(key, wrapped, about)?;
        if opened.expose_secret().len() != KEY {
            return Err(Shut);
        }
        Ok(Self {
            key: Key::init_with_mut(|own| own.copy_from_slice(opened.expose_secret())),
        })
    }

    /// The key wrapped again under `key`, bound to `about`: how a caller's
    /// key is changed, or an object renamed, with not a byte of the object
    /// written again.
    ///
    /// # Errors
    ///
    /// [`seal::Error`], as [`seal::seal`]'s.
    pub fn wrap(&self, key: &Key, about: &[u8]) -> Result<Vec<u8>, seal::Error> {
        seal::seal(key, self.key.expose_secret(), about)
    }

    /// The whole object, read from `input` and opened: its last segment is
    /// the one `input` ends after.
    ///
    /// # Errors
    ///
    /// [`Error`], where this OpenSSL has not the cipher or will not key it:
    /// this machine's failure, which says so, never a refusal of the object.
    pub fn open<R: Read>(&self, input: R) -> Result<Opener<R>, Error> {
        Opener::new(&self.key, input, 0, None, 0, u64::MAX)
    }

    /// The part `span` of the object, opened from `input`, which holds
    /// exactly [`Span::sealed`]'s bytes of the sealed object.
    ///
    /// # Errors
    ///
    /// As [`Unwrapped::open`]'s.
    pub fn open_span<R: Read>(&self, span: &Span, input: R) -> Result<Opener<R>, Error> {
        Opener::new(
            &self.key,
            input,
            span.first,
            Some((span.last, span.ends)),
            span.skip,
            span.length,
        )
    }
}

/// Where an opener stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    /// A segment more is to be read.
    Reading,
    /// The last segment it was to read has opened.
    Done,
    /// A segment did not open: nothing more is read.
    Refused,
    /// The input failed, as of this kind: nothing more is read.
    Failed(io::ErrorKind),
}

/// An object, or a part of it, read from `R` and opened a segment at a time,
/// each segment's bytes handed out only once its tag is checked.
///
/// A refusal is an [`io::Error`] of the kind [`io::ErrorKind::InvalidData`]
/// whose inner error is a [`Shut`]; the input's own errors are handed on as
/// they came, and every read after one fails of its kind. After either,
/// nothing more is read.
///
/// **The reader's duty.** What it has handed out is only ever the object's
/// beginning, each byte checked, but not yet the object: the object is
/// whole, and its bytes may be used as it, only once a read answers
/// `Ok(0)`. A reader that meets an error instead discards everything handed
/// out before it -- the segments before a refused one are genuine, but the
/// object they begin was cut, changed or extended after them.
pub struct Opener<R: Read> {
    segments: Segments,
    number: u64,
    /// The last segment it reads, and whether it is the object's last: none
    /// where the object is read whole, to the input's end.
    last: Option<(u64, bool)>,
    input: R,
    /// The input's byte after the last segment read, which told that it was
    /// not the last.
    ahead: Option<u8>,
    /// The segment as read, and as opened: a buffer of a whole segment,
    /// made once.
    sealed: Vec<u8>,
    plain: Box<[u8]>,
    /// What of the opened segment is handed out next, and where it ends.
    at: usize,
    end: usize,
    /// How many of the first segment's bytes are passed over, and how many
    /// bytes are still to be handed out.
    skip: usize,
    left: u64,
    state: State,
}

/// The refusal an opener reads as.
fn refused() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, Shut)
}

impl<R: Read> Opener<R> {
    fn new(
        key: &Key,
        input: R,
        first: u64,
        last: Option<(u64, bool)>,
        skip: u64,
        left: u64,
    ) -> Result<Self, Error> {
        Ok(Self {
            segments: Segments::keyed(key, false)?,
            number: first,
            last,
            input,
            ahead: None,
            sealed: Vec::with_capacity(SEALED_SEGMENT + 1),
            plain: vec![0; SEGMENT].into_boxed_slice(),
            at: 0,
            end: 0,
            // A span's skip is less than a segment; one past what a `usize`
            // counts is refused as more than its segment holds.
            skip: usize::try_from(skip).unwrap_or(usize::MAX),
            left,
            state: State::Reading,
        })
    }

    /// Read and open the next segment.
    fn next_segment(&mut self) -> Result<(), io::Error> {
        // Refused, unless the segment opens.
        self.state = State::Refused;
        self.sealed.clear();
        self.at = 0;
        self.end = 0;
        self.sealed.extend(self.ahead.take());
        // A byte past a whole segment, to tell whether another follows.
        let reach = SEALED_SEGMENT + 1 - self.sealed.len();
        if let Err(error) = (&mut self.input)
            .take(reach as u64)
            .read_to_end(&mut self.sealed)
        {
            self.state = State::Failed(error.kind());
            return Err(error);
        }
        let more = self.sealed.len() > SEALED_SEGMENT;
        if more {
            self.ahead = self.sealed.pop();
        }
        let (stops, last) = match self.last {
            None => (!more, !more),
            Some((stop, ends)) => {
                let stops = self.number == stop;
                // The span's last segment ends the input, and every one
                // before it has another after it.
                if stops == more {
                    return Err(refused());
                }
                (stops, stops && ends)
            }
        };
        // The one way an object ends in a segment of nothing is to hold
        // nothing.
        if last && self.number > 0 && self.sealed.len() == TAG {
            return Err(refused());
        }
        let opened = self
            .segments
            .open(self.number, last, &self.sealed, &mut self.plain)
            .map_err(|Shut| refused())?;
        self.number += 1;
        let wanted = usize::try_from(self.left).unwrap_or(usize::MAX);
        let handed = wanted.min(opened.saturating_sub(self.skip));
        // A span's first segment holds more than is passed over of it, and
        // its last all that is still to be handed out: a span of a layout
        // longer than the object is refused, never read as the object's end.
        if self.last.is_some() && (self.skip >= opened || (stops && handed < wanted)) {
            return Err(refused());
        }
        self.at = self.skip;
        self.skip = 0;
        self.end = self.at + handed;
        self.left -= handed as u64;
        self.state = if stops { State::Done } else { State::Reading };
        Ok(())
    }
}

impl<R: Read> Read for Opener<R> {
    fn read(&mut self, into: &mut [u8]) -> Result<usize, io::Error> {
        while self.at == self.end {
            match self.state {
                State::Reading => self.next_segment()?,
                State::Done => return Ok(0),
                State::Refused => return Err(refused()),
                State::Failed(kind) => {
                    return Err(io::Error::new(
                        kind,
                        "an earlier read of the sealed object failed",
                    ));
                }
            }
        }
        let handed = into.len().min(self.end - self.at);
        into[..handed].copy_from_slice(&self.plain[self.at..self.at + handed]);
        self.at += handed;
        Ok(handed)
    }
}

impl<R: Read> fmt::Debug for Opener<R> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Opener")
            .field("segment", &self.number)
            .field("last", &self.last)
            .field("state", &self.state)
            .finish_non_exhaustive()
    }
}

/// The shape of a sealed object: how long it is, opened and sealed, and in
/// how many segments.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Layout {
    plain: u64,
    segments: u64,
}

impl Layout {
    /// The layout of an object of `plain` bytes; none where its sealed
    /// length would be past what a `u64` counts.
    #[must_use]
    pub fn of_plain(plain: u64) -> Option<Self> {
        let segments = plain.div_ceil(SEGMENT_BYTES).max(1);
        plain.checked_add(segments * TAG_BYTES)?;
        Some(Self { plain, segments })
    }

    /// The layout of an object sealed into `sealed` bytes.
    ///
    /// # Errors
    ///
    /// [`Shut`], for a length no object is sealed to: shorter than a tag,
    /// or whose last segment would hold a tag and nothing besides it after
    /// a segment before it.
    pub fn of_sealed(sealed: u64) -> Result<Self, Shut> {
        let segments = sealed.div_ceil(SEALED_BYTES);
        let tail = sealed - segments.saturating_sub(1) * SEALED_BYTES;
        if tail < TAG_BYTES || (segments > 1 && tail == TAG_BYTES) {
            return Err(Shut);
        }
        Ok(Self {
            plain: sealed - segments * TAG_BYTES,
            segments,
        })
    }

    /// How many bytes the object holds.
    #[must_use]
    pub fn plain(self) -> u64 {
        self.plain
    }

    /// How many bytes it is sealed into.
    #[must_use]
    pub fn sealed(self) -> u64 {
        self.plain + self.segments * TAG_BYTES
    }

    /// How many segments it is sealed in: one at the least.
    #[must_use]
    pub fn segments(self) -> u64 {
        self.segments
    }

    /// Where the object's bytes `range` lie sealed; none where the range
    /// holds nothing or reaches past the object's end.
    #[must_use]
    pub fn span(self, range: Range<u64>) -> Option<Span> {
        if range.start >= range.end || range.end > self.plain {
            return None;
        }
        let first = range.start / SEGMENT_BYTES;
        let last = (range.end - 1) / SEGMENT_BYTES;
        let ends = last + 1 == self.segments;
        // The object's last segment ends where the object does, which a
        // whole segment past it could not be counted to near `u64::MAX`.
        let end = if ends {
            self.sealed()
        } else {
            (last + 1) * SEALED_BYTES
        };
        Some(Span {
            first,
            last,
            ends,
            sealed: first * SEALED_BYTES..end,
            skip: range.start - first * SEGMENT_BYTES,
            length: range.end - range.start,
        })
    }
}

/// Where a part of a sealed object lies, and how it is opened
/// ([`Unwrapped::open_span`]): the segments that hold it, whether the last of
/// them is the object's last, and what of them is the part.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Span {
    first: u64,
    last: u64,
    ends: bool,
    sealed: Range<u64>,
    skip: u64,
    length: u64,
}

impl Span {
    /// The sealed object's bytes that hold the part: what the opener is to
    /// be given, and nothing else.
    #[must_use]
    pub fn sealed(&self) -> Range<u64> {
        self.sealed.clone()
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read as _, Write as _};

    use atomos_secret::{KEY, Key};

    use super::{Error, NONCE, Opener, SEGMENT, Sealer, Segments, TAG, Unwrapped, nonce};
    use crate::seal::Shut;

    /// `plain` sealed as the segment `number`.
    fn sealed_as(segments: &mut Segments, number: u64, last: bool, plain: &[u8]) -> Vec<u8> {
        let mut sealed = vec![0; plain.len() + TAG];
        let length = segments
            .seal(number, last, plain, &mut sealed)
            .expect("sealed");
        assert_eq!(length, sealed.len());
        sealed
    }

    /// What a buffer holds before a segment is opened into it.
    const HELD: u8 = 0xa5;

    /// `sealed` opened as the segment `number`: its bytes, or the refusal
    /// and what the buffer it was opened into holds after it -- which held
    /// [`HELD`] before, so that it tells what was written.
    fn opened_as(
        segments: &mut Segments,
        number: u64,
        last: bool,
        sealed: &[u8],
    ) -> Result<Vec<u8>, (Shut, Vec<u8>)> {
        let mut plain = vec![HELD; SEGMENT];
        match segments.open(number, last, sealed, &mut plain) {
            Ok(length) => Ok(plain[..length].to_vec()),
            Err(refused) => Err((refused, plain)),
        }
    }

    /// A buffer after a refusal: what the cipher could have written, wiped,
    /// and the rest as it was.
    fn wiped(written: usize) -> Vec<u8> {
        let mut plain = vec![HELD; SEGMENT];
        plain[..written].fill(0);
        plain
    }

    /// The known answers' key: the bytes 0 to 31.
    fn counting_key() -> Key {
        Key::init_with_mut(|key| {
            for (byte, value) in key.iter_mut().zip(0u8..) {
                *byte = value;
            }
        })
    }

    /// The object of `length` bytes the known answers seal: byte `i` is
    /// `i` modulo 251, a prime, so that no segment repeats another.
    fn counted(length: usize) -> Vec<u8> {
        (0..length)
            .map(|index| u8::try_from(index % 251).expect("below 251"))
            .collect()
    }

    /// Verifies: REQ-CRYPTO-1. Technique: partition (each way sealing
    /// fails). Oracle: specification (what each says, and the cause under
    /// it).
    #[test]
    fn each_failure_to_seal_says_what_failed() {
        let said = Error::Uncipherable {
            why: atomos_openssl::error::ErrorStack::get().into(),
        }
        .to_string();
        assert!(
            said.starts_with("this OpenSSL has no AES-256-GCM: "),
            "{said}"
        );
        let said = Error::from(crate::random::Unavailable {
            why: atomos_openssl::error::ErrorStack::get().into(),
        })
        .to_string();
        assert!(
            said.starts_with("this machine would not produce randomness"),
            "{said}"
        );
        let wrap = Error::from(crate::seal::Error::Unsealed);
        assert_eq!(
            std::error::Error::source(&wrap).map(ToString::to_string),
            Some("the secret could not be sealed".to_owned())
        );
        assert_eq!(format!("{:?}", Error::Broken), "Broken");
        assert_eq!(
            Error::Unkeyed.to_string(),
            "the cipher could not be keyed with the object's key"
        );
    }

    /// Verifies: REQ-CRYPTO-2. Technique: partition (an opener made, and the
    /// error one not made is). Oracle: specification (an opener not made is
    /// this machine's [`Error`], which says the cipher it lacked -- never a
    /// [`Shut`], which reads as an object changed).
    #[test]
    fn an_opener_not_made_is_the_machine_s_error_never_a_refusal() {
        let key = counting_key();
        let wrapped = crate::seal::seal(&key, &key.expose_secret()[..], b"o").expect("wrapped");
        let unwrapped = Unwrapped::new(&key, &wrapped, b"o").expect("unwrapped");
        let whole: Result<Opener<&[u8]>, Error> = unwrapped.open(&[][..]);
        assert!(whole.is_ok());
        let span = super::Layout::of_plain(1)
            .and_then(|layout| layout.span(0..1))
            .expect("a span");
        let part: Result<Opener<&[u8]>, Error> = unwrapped.open_span(&span, &[][..]);
        assert!(part.is_ok());
        let said = Error::Uncipherable {
            why: atomos_openssl::error::ErrorStack::get().into(),
        }
        .to_string();
        assert!(said.contains("AES-256-GCM"), "{said}");
        assert!(!said.contains(&Shut.to_string()), "{said}");
    }

    /// Verifies: REQ-CRYPTO-4. Technique: boundary. Oracle:
    /// specification (the module's frame: the number big-endian in eleven
    /// bytes, then the flag).
    #[test]
    fn a_nonce_is_its_segment_s_number_then_its_flag() {
        assert_eq!(nonce(0, false), [0; NONCE]);
        assert_eq!(nonce(0, true), [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        assert_eq!(nonce(1, false), [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0]);
        assert_eq!(
            nonce(u64::MAX, true),
            [0, 0, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 1]
        );
        assert_eq!(
            nonce(0x0102_0304_0506_0708, false),
            [0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 0]
        );
    }

    /// Verifies: REQ-CRYPTO-1, REQ-CRYPTO-4. Technique: boundary.
    /// Oracle: reference (the GCM specification's test cases 13 and 14, the
    /// published AES-256 answers for the key and nonce of zeros -- a first
    /// segment that is not the last).
    #[test]
    fn a_first_segment_under_zeros_is_gcm_s_published_answer() {
        // D. McGrew and J. Viega, "The Galois/Counter Mode of Operation
        // (GCM)", revised 2005, appendix B.
        let zeros = Key::default();
        let mut sealing = Segments::keyed(&zeros, true).expect("keyed");
        let empty = sealed_as(&mut sealing, 0, false, &[]);
        assert_eq!(
            atomos_hexadecimal::encode(&empty),
            "530f8afbc74536b9a963b4f1c4cb738b"
        );
        let block = sealed_as(&mut sealing, 0, false, &[0u8; 16]);
        assert_eq!(
            atomos_hexadecimal::encode(&block),
            "cea7403d4d606b6e074ec5d3baf39d18d0d1c8a799996bf0265b98b5d48ab919"
        );
        let mut opening = Segments::keyed(&zeros, false).expect("keyed");
        assert_eq!(opened_as(&mut opening, 0, false, &block), Ok(vec![0u8; 16]));
    }

    /// Verifies: REQ-CRYPTO-2. Technique: state-transition (a segment at
    /// another place, with the other flag, cut, empty). Oracle:
    /// specification (STREAM: a segment opens at its own place and flag
    /// alone).
    #[test]
    fn a_segment_opens_at_its_own_place_with_its_own_flag_alone() {
        let key = counting_key();
        let mut sealing = Segments::keyed(&key, true).expect("keyed");
        let sealed = sealed_as(&mut sealing, 7, false, b"a segment");
        let mut opening = Segments::keyed(&key, false).expect("keyed");
        // Refused, with nothing unchecked left behind to hand out: the
        // bytes the cipher wrote before the tag failed are wiped.
        for (number, last) in [(7, true), (6, false), (8, false), (0, false)] {
            assert_eq!(
                opened_as(&mut opening, number, last, &sealed),
                Err((Shut, wiped(9)))
            );
        }
        assert_eq!(
            opened_as(&mut opening, 7, false, &sealed[..TAG - 1]),
            Err((Shut, wiped(0)))
        );
        // A segment longer than a whole one is refused before the cipher
        // is asked.
        let long = vec![0; SEGMENT + TAG + 1];
        assert_eq!(
            opened_as(&mut opening, 7, false, &long),
            Err((Shut, wiped(0)))
        );
        assert_eq!(
            opened_as(&mut opening, 7, false, &sealed),
            Ok(b"a segment".to_vec())
        );
    }

    /// Verifies: REQ-CRYPTO-2. Technique: state-transition (an object whose
    /// last segment holds a tag alone after a whole one: tags that hold, in
    /// a frame no sealer writes). Oracle: specification (the frame: an object
    /// ends in an empty segment only where it is empty).
    #[test]
    fn an_empty_last_segment_after_a_whole_one_is_refused_though_its_tags_hold() {
        let key = counting_key();
        let mut sealing = Segments::keyed(&key, true).expect("keyed");
        let whole = sealed_as(&mut sealing, 0, false, &counted(SEGMENT));
        let empty = sealed_as(&mut sealing, 1, true, &[]);
        let frame = [&whole[..], &empty[..]].concat();
        // Each segment opens at its place.
        let mut opening = Segments::keyed(&key, false).expect("keyed");
        assert_eq!(
            opened_as(&mut opening, 0, false, &whole),
            Ok(counted(SEGMENT))
        );
        assert_eq!(opened_as(&mut opening, 1, true, &empty), Ok(Vec::new()));
        // The frame does not: its length is none an object has, and the
        // opener refuses its last segment.
        assert_eq!(super::Layout::of_sealed(frame.len() as u64), Err(Shut));
        let wrapped = crate::seal::seal(&key, &key.expose_secret()[..], b"o").expect("wrapped");
        let mut opener = Unwrapped::new(&key, &wrapped, b"o")
            .expect("unwrapped")
            .open(frame.as_slice())
            .expect("an opener");
        let mut handed = Vec::new();
        let error = opener.read_to_end(&mut handed).expect_err("refused");
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
        assert_eq!(handed, counted(SEGMENT));
    }

    /// Verifies: REQ-CRYPTO-1, REQ-CRYPTO-4. Technique: differential,
    /// boundary (none, one byte, a segment less one, one, one more, two, two and
    /// one). Oracle: reference (an independent implementation of the
    /// frame over Python's `cryptography`, its answers recorded in
    /// `tests/fixtures/object/known.tsv` by `make-fixtures.py`).
    #[test]
    fn an_object_seals_as_an_independent_implementation_seals_it() {
        let known = include_str!("../tests/fixtures/object/known.tsv");
        let mut lengths = Vec::new();
        for line in known.lines().filter(|line| !line.starts_with('#')) {
            let [length, digest]: [&str; 2] = line
                .split('\t')
                .collect::<Vec<_>>()
                .try_into()
                .expect("a line of two fields");
            let length: usize = length.parse().expect("a length");
            let plain = counted(length);
            let mut writer = Sealer::keyed(&counting_key(), Vec::new()).expect("a sealer");
            writer.write_all(&plain).expect("written");
            let sealed = writer.finish().expect("sealed");
            assert_eq!(
                atomos_hexadecimal::encode(crate::digest::content(&sealed)),
                digest,
                "{length} bytes"
            );
            // And what the independent implementation sealed opens.
            let wrapped =
                crate::seal::seal(&counting_key(), &counting_key().expose_secret()[..], b"o")
                    .expect("wrapped");
            let unwrapped = Unwrapped::new(&counting_key(), &wrapped, b"o").expect("unwrapped");
            let mut opened = Vec::new();
            unwrapped
                .open(sealed.as_slice())
                .expect("an opener")
                .read_to_end(&mut opened)
                .expect("opened");
            assert_eq!(opened, plain, "{length} bytes");
            lengths.push(length);
        }
        assert_eq!(
            lengths,
            [
                0,
                1,
                33,
                SEGMENT - 1,
                SEGMENT,
                SEGMENT + 1,
                2 * SEGMENT,
                2 * SEGMENT + 1
            ]
        );
        assert_eq!(KEY, 32);
    }
}
