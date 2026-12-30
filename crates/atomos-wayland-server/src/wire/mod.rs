// SPDX-License-Identifier: Apache-2.0
//
// From wayland-backend 0.3.17's `rs/wire.rs` by Elinor Berger and the
// wayland-rs contributors, under the MIT licence (ATTRIBUTION.md): the
// server's half. A request's arguments are read from its frame alone, as
// libwayland 1.23's `wl_connection_demarshal` reads them; what the wire
// format refuses beyond that, and the words each refusal is said in, are
// atomos's own.

//! The wire format of the Wayland protocol, as a server reads a request and
//! writes an event.
//!
//! A message is a header of two 32-bit words in the host's byte order --
//! the object it is sent on, then its length in bytes in the upper half and
//! its opcode in the lower -- and its arguments, each a whole number of
//! words: a number, an object's id, or a string or an array as its length
//! and its bytes padded to a word. A descriptor travels beside the bytes,
//! in the socket's control data, and is taken in the order it came.
//!
//! A request is read once its frame -- the bytes its length word bounds --
//! is whole ([`frame`]), and its arguments only from those bytes
//! ([`arguments`]): an argument that runs past the frame, a request that
//! takes a descriptor none came for, a string without its terminating NUL
//! or a null where the protocol allows none is [`Malformed`], and its
//! client is told `wl_display.error` `invalid_method` at the turn that read
//! it, as libwayland tells it. wayland-backend 0.3.17 read the first of
//! these as bytes still to come and the second as a descriptor still to
//! come, and waited at both (the porting record's D-1, note of
//! 2026-12-23).
//!
//! Three refusals are atomos's own, where libwayland reads on: a frame
//! longer than [`LONGEST`], which libwayland waits for without end; a frame
//! whose length is no whole number of words, which the wire format never
//! writes -- a header and every argument are words -- and libwayland reads
//! as the words it holds, its next message then begun inside this one's
//! last word; and a string that holds a NUL before its terminating one,
//! which the format cannot carry and libwayland serves cut at its first
//! NUL.

use std::ffi::CString;
use std::os::fd::{BorrowedFd, OwnedFd};

use wayland_backend::protocol::{AllowNull, Argument, ArgumentType, Message};
use wayland_backend::smallvec::SmallVec;

/// The bytes of a message's header: its object and its length and opcode.
pub const HEADER: usize = 8;

/// The longest message the protocol carries, in bytes: libwayland's
/// `WL_MAX_MESSAGE_SIZE`, which a peer's buffer holds whole. A request
/// whose length word says more is [`Malformed::TooLong`], never waited for;
/// an event longer is never written ([`Unwritable::TooLong`]).
pub const LONGEST: usize = 4096;

/// The bytes of one word of the wire.
const WORD: usize = 4;

/// A message's arguments, as the protocol's vocabulary holds them.
pub type Arguments<Id, Fd> = SmallVec<[Argument<Id, Fd>; 4]>;

/// What the header of a message says: the object it is sent on, its opcode
/// and the length of its frame in bytes, the header among them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    /// The id of the object the message is sent on.
    pub sender: u32,
    /// Which of the object's messages it is.
    pub opcode: u16,
    /// The bytes of its frame, as its length word says them.
    pub length: usize,
}

/// What the bytes held of a connection make of the next request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Framing {
    /// Its header or its frame is not whole yet: more bytes are to come.
    Incomplete,
    /// Its frame is whole: the first `length` bytes of those held, its
    /// header among them where it is not shorter than one
    /// ([`Malformed::Short`]).
    Whole(Header),
    /// Its length word says more than [`LONGEST`]: no buffer of a peer
    /// holds it, and it is never waited for.
    TooLong(Header),
}

/// How a request breaks the wire format: its client is ended with
/// `wl_display.error` `invalid_method`, each said in atomos's words.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Malformed {
    /// An argument runs past the frame its length word bounds, or the frame
    /// is shorter than its header.
    Short,
    /// The frame's length is no whole number of words.
    Unaligned,
    /// The request takes a descriptor, and none came that a request before
    /// it did not take.
    DescriptorExpected,
    /// A string's bytes do not end in its NUL.
    Unterminated,
    /// A string holds a NUL before its terminating one.
    InnerNul,
    /// A null string, object or new id where the protocol allows none.
    Null,
    /// The frame is longer than [`LONGEST`].
    TooLong,
}

impl Malformed {
    /// What was wrong, as the client is told it after the request it was
    /// wrong in.
    #[must_use]
    pub const fn said(self) -> &'static str {
        match self {
            Self::Short => "the message ends before its header and arguments do",
            Self::Unaligned => "the message's length is no whole number of words",
            Self::DescriptorExpected => "a descriptor it takes did not come",
            Self::Unterminated => "a string does not end in its NUL",
            Self::InnerNul => "a string holds a NUL before its end",
            Self::Null => "a null where the protocol allows none",
            Self::TooLong => "the message is longer than the 4096 bytes the wire carries",
        }
    }
}

/// Why an event is not written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unwritable {
    /// It is longer than [`LONGEST`], which no peer's buffer holds.
    TooLong,
    /// One of its descriptors could not be duplicated: the compositor's
    /// table of descriptors is full.
    Descriptor,
}

/// The next request's frame in `bytes`, the bytes held of a connection.
#[must_use]
pub fn frame(bytes: &[u8]) -> Framing {
    let (Some(sender), Some(word)) = (word_at(bytes, 0), word_at(bytes, WORD)) else {
        return Framing::Incomplete;
    };
    let header = Header {
        sender,
        // The lower half of the word, by construction no more than 16 bits.
        opcode: u16::try_from(word & 0xFFFF).unwrap_or(u16::MAX),
        length: usize::try_from(word >> 16).unwrap_or(usize::MAX),
    };
    if header.length > LONGEST {
        Framing::TooLong(header)
    } else if bytes.len() < header.length {
        Framing::Incomplete
    } else {
        Framing::Whole(header)
    }
}

/// The arguments of `signature` read from `frame`, a request's whole frame
/// (its header first), each descriptor taken by `descriptor` in order, as
/// libwayland's `wl_connection_demarshal` reads them: each argument only
/// from the frame's own bytes, and what follows the last ignored.
///
/// # Errors
///
/// [`Malformed`] for a frame shorter than its header or of a length that
/// is no whole number of words, and at the first argument that breaks the
/// wire format; the descriptors taken before it are closed as the
/// arguments go.
pub fn arguments<F>(
    frame: &[u8],
    signature: &[ArgumentType],
    mut descriptor: impl FnMut() -> Option<F>,
) -> Result<Arguments<u32, F>, Malformed> {
    let mut payload = frame.get(HEADER..).ok_or(Malformed::Short)?;
    if !frame.len().is_multiple_of(WORD) {
        return Err(Malformed::Unaligned);
    }
    let mut read = Arguments::new();
    for kind in signature {
        read.push(match *kind {
            // From the descriptors, never the bytes.
            ArgumentType::Fd => Argument::Fd(descriptor().ok_or(Malformed::DescriptorExpected)?),
            ArgumentType::Int => {
                Argument::Int(i32::from_ne_bytes(next_word(&mut payload)?.to_ne_bytes()))
            }
            ArgumentType::Uint => Argument::Uint(next_word(&mut payload)?),
            ArgumentType::Fixed => {
                Argument::Fixed(i32::from_ne_bytes(next_word(&mut payload)?.to_ne_bytes()))
            }
            ArgumentType::Object(allowed) => {
                let word = next_word(&mut payload)?;
                if word == 0 && allowed == AllowNull::No {
                    return Err(Malformed::Null);
                }
                Argument::Object(word)
            }
            ArgumentType::NewId => {
                let word = next_word(&mut payload)?;
                if word == 0 {
                    return Err(Malformed::Null);
                }
                Argument::NewId(word)
            }
            ArgumentType::Str(allowed) => {
                let word = next_word(&mut payload)?;
                if word == 0 {
                    if allowed == AllowNull::No {
                        return Err(Malformed::Null);
                    }
                    Argument::Str(None)
                } else {
                    let (bytes, rest) = padded(payload, word)?;
                    payload = rest;
                    Argument::Str(Some(Box::new(string(bytes)?)))
                }
            }
            ArgumentType::Array => {
                let word = next_word(&mut payload)?;
                let (bytes, rest) = padded(payload, word)?;
                payload = rest;
                Argument::Array(Box::new(bytes.to_vec()))
            }
        });
    }
    Ok(read)
}

/// `message` written at the end of `bytes`, its descriptors duplicated onto
/// the end of `descriptors`; neither changed where it is not written.
///
/// # Errors
///
/// [`Unwritable::TooLong`] for a message longer than [`LONGEST`];
/// [`Unwritable::Descriptor`] where a descriptor cannot be duplicated.
pub fn write(
    message: &Message<u32, BorrowedFd<'_>>,
    bytes: &mut Vec<u8>,
    descriptors: &mut Vec<OwnedFd>,
) -> Result<(), Unwritable> {
    let length = message
        .args
        .iter()
        .map(|argument| match argument {
            Argument::Str(Some(text)) => WORD + padded_length(text.as_bytes_with_nul().len()),
            Argument::Array(array) => WORD + padded_length(array.len()),
            Argument::Fd(_) => 0,
            _ => WORD,
        })
        .fold(HEADER, usize::saturating_add);
    if length > LONGEST {
        return Err(Unwritable::TooLong);
    }
    let mut duplicated = Vec::new();
    for argument in &message.args {
        if let Argument::Fd(descriptor) = argument {
            duplicated.push(
                descriptor
                    .try_clone_to_owned()
                    .map_err(|_| Unwritable::Descriptor)?,
            );
        }
    }
    // No more than LONGEST, which fits the upper half of the word.
    let length_word = u32::try_from(length).unwrap_or(0) << 16;
    bytes.extend_from_slice(&message.sender_id.to_ne_bytes());
    bytes.extend_from_slice(&(length_word | u32::from(message.opcode)).to_ne_bytes());
    for argument in &message.args {
        match argument {
            Argument::Int(value) | Argument::Fixed(value) => {
                bytes.extend_from_slice(&value.to_ne_bytes());
            }
            Argument::Uint(value) | Argument::Object(value) | Argument::NewId(value) => {
                bytes.extend_from_slice(&value.to_ne_bytes());
            }
            Argument::Str(Some(text)) => put_padded(bytes, text.as_bytes_with_nul()),
            Argument::Str(None) => bytes.extend_from_slice(&0_u32.to_ne_bytes()),
            Argument::Array(array) => put_padded(bytes, array),
            Argument::Fd(_) => {}
        }
    }
    descriptors.append(&mut duplicated);
    Ok(())
}

/// The string of `bytes`, a string argument's bytes with its terminating
/// NUL.
fn string(bytes: &[u8]) -> Result<CString, Malformed> {
    let Some((&0, text)) = bytes.split_last() else {
        return Err(Malformed::Unterminated);
    };
    CString::new(text).map_err(|_| Malformed::InnerNul)
}

/// The word at `at` of `bytes`, where it is whole.
fn word_at(bytes: &[u8], at: usize) -> Option<u32> {
    let word = bytes.get(at..at.checked_add(WORD)?)?;
    Some(u32::from_ne_bytes(word.try_into().ok()?))
}

/// The first word of `payload`, taken from it: [`Malformed::Short`] where
/// it is not whole.
fn next_word(payload: &mut &[u8]) -> Result<u32, Malformed> {
    let bytes: &[u8] = payload;
    let (word, rest) = bytes.split_first_chunk::<WORD>().ok_or(Malformed::Short)?;
    *payload = rest;
    Ok(u32::from_ne_bytes(*word))
}

/// The `length` bytes at the start of `payload`, and what follows their
/// padding to a word.
fn padded(payload: &[u8], length: u32) -> Result<(&[u8], &[u8]), Malformed> {
    let length = usize::try_from(length).map_err(|_| Malformed::Short)?;
    let bytes = payload.get(..length).ok_or(Malformed::Short)?;
    let rest = payload
        .get(padded_length(length)..)
        .ok_or(Malformed::Short)?;
    Ok((bytes, rest))
}

/// `length` rounded up to a whole number of words.
const fn padded_length(length: usize) -> usize {
    length.saturating_add(WORD - 1) / WORD * WORD
}

/// `data` written as its length and its bytes padded to a word.
fn put_padded(bytes: &mut Vec<u8>, data: &[u8]) {
    // A message is no longer than LONGEST, so its parts fit a word.
    bytes.extend_from_slice(&u32::try_from(data.len()).unwrap_or(0).to_ne_bytes());
    bytes.extend_from_slice(data);
    bytes.resize(bytes.len() + (padded_length(data.len()) - data.len()), 0);
}

#[cfg(test)]
mod tests;
