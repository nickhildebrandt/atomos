// SPDX-License-Identifier: Apache-2.0

//! A pack of one object (`gitformat-pack(5)`): `PACK`, its version, 2, and
//! its count of objects, 1, each a 32-bit number in network order; the
//! object's header -- its kind in three bits, its size in four and seven
//! more a byte while a byte's high bit is set -- and its content as one
//! zlib stream; then the SHA-1 of every byte before it, the pack's trailer.
//!
//! The object is never a delta: one object has nothing in its pack to be a
//! delta of, and one by its base's name (`ref-delta`) is a base the request
//! never had. It is read as it arrives -- the trailer held back from the
//! inflater, which then ends exactly where the trailer begins -- and written
//! into the caller's writer, never held whole: its size held to the most
//! the caller takes before a byte is inflated, and its stream to that size
//! at the byte past it; its name recomputed from its kind, size and content
//! and held to the one wanted; the trailer to the SHA-1 of the pack.

use std::io::{self, ErrorKind, Read, Write};
use std::sync::Arc;

use atomos_archive_decoder::{Bounds, Decoder};
use atomos_archive_methods::Zlib;
use atomos_cryptography::digest::GitHashing;

use crate::{Error, Kind, ObjectName};

/// How long the pack's trailer is: a SHA-1.
const TRAILER: usize = 20;

/// What is read of the pack at once, and inflated at once.
const PIECE: usize = 64 << 10;

/// The memory the object's inflater may take: zlib's window.
const INFLATER_MEMORY: u64 = 64 << 10;

/// What a pack of one object was read as: the object written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Unpacked {
    /// Its kind.
    pub kind: Kind,
    /// Its size, every byte of which was written.
    pub size: u64,
}

/// The most an answer that carries a pack of one object of at most `most`
/// bytes can be, its sections and its side band's packets counted: the
/// object, zlib's stored blocks around it where it does not compress, the
/// side band's five bytes a packet, and room for every line before the
/// pack. What a transport reads of such an answer, and no more.
#[must_use]
pub const fn answer_most(most: u64) -> u64 {
    most.saturating_add(most / 1024).saturating_add(64 << 10)
}

/// The one object of `pack`, which is to be `wanted` and at most `most`
/// bytes: written into `into` as it is inflated, and held to its name and
/// the pack's trailer once its last byte is.
///
/// What was written before a refusal is no object: the caller drops it.
///
/// # Errors
///
/// [`Error::NotAPack`], [`Error::PackVersion`] and [`Error::Objects`] for
/// a header that is not a pack of one object; [`Error::Delta`] and
/// [`Error::UnknownKind`] for an object that is none of the four kinds,
/// [`Error::SizeLength`] for a size past 64 bits, [`Error::Larger`] for
/// one past `most`; [`Error::Inflated`] and [`Error::Shorter`] for a zlib
/// stream that does not inflate to the object's size; [`Error::AfterObject`]
/// for bytes between it and the trailer; [`Error::Checksum`] for a
/// trailer that is not the pack's SHA-1; [`Error::Unwanted`] for another
/// object; [`Error::Cut`] for a pack that ends early; [`Error::Written`]
/// where `into` refused; and what reading `pack` failed with.
pub fn read(
    pack: impl Read,
    wanted: &ObjectName,
    most: u64,
    into: &mut dyn Write,
) -> Result<Unpacked, Error> {
    let mut withheld = Withheld {
        input: pack,
        buffer: Vec::with_capacity(PIECE + TRAILER),
        start: 0,
        ended: false,
    };
    let mut hashed = Hashed {
        input: &mut withheld,
        checksum: GitHashing::pack(),
        taken: 0,
    };
    let mut header = [0_u8; 12];
    exactly(&mut hashed, &mut header, "the pack's header")?;
    if &header[..4] != b"PACK" {
        return Err(Error::NotAPack);
    }
    let version = u32::from_be_bytes([header[4], header[5], header[6], header[7]]);
    if version != 2 {
        return Err(Error::PackVersion { version });
    }
    let count = u32::from_be_bytes([header[8], header[9], header[10], header[11]]);
    if count != 1 {
        return Err(Error::Objects { count });
    }
    let (kind, size) = object_header(&mut hashed)?;
    if size > most {
        return Err(Error::Larger { size, most });
    }
    let before = hashed.taken;
    let mut naming = GitHashing::object(kind.word(), size);
    let consumed = inflated(&mut hashed, size, (&mut naming, into))?;
    if hashed.taken - before != consumed {
        return Err(Error::AfterObject);
    }
    let checksum = hashed.checksum;
    let mut byte = [0_u8; 1];
    if filled(&mut withheld, &mut byte)? != 0 {
        return Err(Error::AfterObject);
    }
    // Held back from what was read: the pack's last TRAILER bytes, all of
    // them, since what was read before them was a header and a stream.
    let trailer = withheld.held();
    let found = checksum.finish();
    if found != trailer {
        return Err(Error::Checksum {
            written: atomos_hexadecimal::encode(trailer),
            found: atomos_hexadecimal::encode(found),
        });
    }
    let found = ObjectName::new(naming.finish());
    if found != *wanted {
        return Err(Error::Unwanted {
            kind: kind.word(),
            found,
            wanted: *wanted,
        });
    }
    Ok(Unpacked { kind, size })
}

/// The object's header: its kind, and its size.
fn object_header(input: &mut impl Read) -> Result<(Kind, u64), Error> {
    let mut byte = [0_u8; 1];
    exactly(input, &mut byte, "the object's header")?;
    let code = (byte[0] >> 4) & 0x07;
    let kind = match (code, Kind::of(code)) {
        (_, Some(kind)) => kind,
        (6 | 7, None) => return Err(Error::Delta),
        (code, None) => return Err(Error::UnknownKind { code }),
    };
    let mut size = u64::from(byte[0] & 0x0f);
    let mut shift = 4_u32;
    while byte[0] & 0x80 != 0 {
        exactly(input, &mut byte, "the object's header")?;
        let part = u64::from(byte[0] & 0x7f);
        if shift >= u64::BITS || part.leading_zeros() < shift {
            return Err(Error::SizeLength);
        }
        size |= part << shift;
        shift += 7;
    }
    Ok((kind, size))
}

/// The object's zlib stream from `input`, inflated to exactly `size` bytes
/// into `into` and fed to `naming` as it goes: how many bytes of `input`
/// the stream took.
fn inflated(
    input: &mut impl Read,
    size: u64,
    (naming, into): (&mut GitHashing, &mut dyn Write),
) -> Result<u64, Error> {
    let mut decoder = Decoder::new(
        Zlib::default(),
        input,
        Bounds {
            expanded_bytes: size,
            memory_bytes: INFLATER_MEMORY,
        },
    );
    let mut piece = vec![0_u8; PIECE];
    loop {
        let read = match decoder.read(&mut piece) {
            Ok(0) => break,
            Ok(read) => read,
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            Err(error) => return Err(refused(size, error)),
        };
        naming.update(&piece[..read]);
        into.write_all(&piece[..read])
            .map_err(|error| Error::Written(Arc::new(error)))?;
    }
    let made = decoder.expanded();
    if made != size {
        return Err(Error::Shorter { size, made });
    }
    decoder.consumed().ok_or(Error::Cut {
        inside: "the object's zlib stream",
    })
}

/// What the decoder's `error` says: the reading's own failure where the
/// input failed, carried through -- the host's refusal on its side band, a
/// pack cut short -- else the stream's. Every error the decoder reads with
/// carries its own; one that would not is the input's.
fn refused(size: u64, error: io::Error) -> Error {
    let why = atomos_archive_decoder::Error::of(&error)
        .cloned()
        .unwrap_or(atomos_archive_decoder::Error::Unread {
            encoding: atomos_archive_decoder::Encoding::Zlib,
            why: Arc::new(error),
        });
    match why {
        atomos_archive_decoder::Error::Unread { why, .. } => why
            .get_ref()
            .and_then(|inner| inner.downcast_ref::<Error>())
            .cloned()
            .unwrap_or(Error::Unread(why)),
        why => Error::Inflated { size, why },
    }
}

/// `buffer` filled whole from `input`, or [`Error::Cut`] inside `inside`.
fn exactly(input: &mut impl Read, buffer: &mut [u8], inside: &'static str) -> Result<(), Error> {
    if filled(input, buffer)? == buffer.len() {
        Ok(())
    } else {
        Err(Error::Cut { inside })
    }
}

/// `buffer` filled from `input` as far as it goes: how many bytes came.
fn filled(input: &mut impl Read, buffer: &mut [u8]) -> Result<usize, Error> {
    let mut filled = 0;
    while filled < buffer.len() {
        match input.read(&mut buffer[filled..]) {
            Ok(0) => break,
            Ok(read) => filled += read,
            Err(error) if error.kind() == ErrorKind::Interrupted => {}
            Err(error) => return Err(Error::of(error)),
        }
    }
    Ok(filled)
}

/// The pack's bytes but its last [`TRAILER`], which it holds back until
/// the pack ends ([`Withheld::held`]).
struct Withheld<R> {
    /// The pack.
    input: R,
    /// What was read of it and not yet handed on, from `start`.
    buffer: Vec<u8>,
    /// Where in `buffer` what is not yet handed on begins.
    start: usize,
    /// Whether the pack has ended.
    ended: bool,
}

impl<R> Withheld<R> {
    /// What it holds back: once the pack has ended, its last
    /// [`TRAILER`] bytes -- all of a pack no longer than them.
    fn held(&self) -> &[u8] {
        &self.buffer[self.start..]
    }
}

impl<R: Read> Read for Withheld<R> {
    fn read(&mut self, out: &mut [u8]) -> Result<usize, io::Error> {
        loop {
            let ready = (self.buffer.len() - self.start).saturating_sub(TRAILER);
            if ready > 0 || out.is_empty() {
                let handed = ready.min(out.len());
                out[..handed].copy_from_slice(&self.buffer[self.start..self.start + handed]);
                self.start += handed;
                return Ok(handed);
            }
            if self.ended {
                return Ok(0);
            }
            self.buffer.drain(..self.start);
            self.start = 0;
            let kept = self.buffer.len();
            self.buffer.resize(kept + PIECE, 0);
            let read = loop {
                match self.input.read(&mut self.buffer[kept..]) {
                    Ok(read) => break read,
                    Err(error) if error.kind() == ErrorKind::Interrupted => {}
                    Err(error) => {
                        self.buffer.truncate(kept);
                        return Err(error);
                    }
                }
            };
            self.buffer.truncate(kept + read);
            self.ended = read == 0;
        }
    }
}

/// What passes through it, fed to the pack's checksum and counted.
struct Hashed<'a, R> {
    /// What it reads.
    input: &'a mut R,
    /// The pack's SHA-1, fed so far.
    checksum: GitHashing,
    /// How many bytes passed.
    taken: u64,
}

impl<R: Read> Read for Hashed<'_, R> {
    fn read(&mut self, out: &mut [u8]) -> Result<usize, io::Error> {
        let read = self.input.read(out)?;
        self.checksum.update(&out[..read]);
        self.taken += read as u64;
        Ok(read)
    }
}
