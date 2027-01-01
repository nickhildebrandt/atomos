// SPDX-License-Identifier: Apache-2.0

//! pkt-lines (`gitprotocol-common(5)`): a packet is four hexadecimal digits
//! that say its length, those four counted, and its data; `0000` is a flush
//! packet, `0001` a delimiter and `0002` a response's end, each without
//! data; `0003` is none, and no packet is longer than [`LARGEST`]. A packet
//! of length `0004` is one of no data, which Git sends nowhere and reads as
//! one.

use std::io::{ErrorKind, Read};

use crate::Error;

/// The longest a packet may be, its length's four digits counted.
pub const LARGEST: usize = 65520;

/// The flush packet: the end of a list, or of a request.
pub const FLUSH: &[u8; 4] = b"0000";

/// The delimiter packet: between a request's command and its arguments, and
/// between an answer's sections.
pub const DELIMITER: &[u8; 4] = b"0001";

/// One packet of a stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Packet<'a> {
    /// A packet of data.
    Data(&'a [u8]),
    /// `0000`.
    Flush,
    /// `0001`.
    Delimiter,
    /// `0002`.
    ResponseEnd,
}

/// The packets of `input`, read one at a time as they are asked for.
#[derive(Debug)]
pub struct Lines<R> {
    /// The stream.
    input: R,
    /// The last data packet's data.
    data: Vec<u8>,
}

impl<R: Read> Lines<R> {
    /// The packets of `input`.
    pub fn new(input: R) -> Self {
        Self {
            input,
            data: Vec::with_capacity(LARGEST),
        }
    }

    /// The next packet; none where the stream ends between two packets.
    ///
    /// # Errors
    ///
    /// [`Error::Length`] for a length that is not four hexadecimal digits,
    /// [`Error::Reserved`] for `0003`, [`Error::Oversized`] for one past
    /// [`LARGEST`], [`Error::Cut`] for a stream that ends inside a packet,
    /// and [`Error::Unread`] where it could not be read.
    pub fn packet(&mut self) -> Result<Option<Packet<'_>>, Error> {
        let mut length = [0_u8; 4];
        match filled(&mut self.input, &mut length)? {
            0 => return Ok(None),
            4 => {}
            _ => {
                return Err(Error::Cut {
                    inside: "a packet's length",
                });
            }
        }
        let Some(length) = std::str::from_utf8(&length)
            .ok()
            .and_then(|digits| usize::from_str_radix(digits, 16).ok())
            .filter(|_| length.iter().all(u8::is_ascii_hexdigit))
        else {
            return Err(Error::Length {
                said: crate::said(&length),
            });
        };
        match length {
            0 => return Ok(Some(Packet::Flush)),
            1 => return Ok(Some(Packet::Delimiter)),
            2 => return Ok(Some(Packet::ResponseEnd)),
            3 => return Err(Error::Reserved),
            length if length > LARGEST => return Err(Error::Oversized { length }),
            _ => {}
        }
        self.data.resize(length - 4, 0);
        if filled(&mut self.input, &mut self.data)? != self.data.len() {
            return Err(Error::Cut {
                inside: "a packet's data",
            });
        }
        Ok(Some(Packet::Data(&self.data)))
    }

    /// Nothing more: the stream ends here.
    ///
    /// # Errors
    ///
    /// [`Error::Trailing`] where a byte follows, and [`Error::Unread`] where
    /// it could not be read.
    pub fn ended(mut self) -> Result<(), Error> {
        match filled(&mut self.input, &mut [0_u8; 1])? {
            0 => Ok(()),
            _ => Err(Error::Trailing),
        }
    }
}

/// `data`, a line of text, without the one line feed that ends it where
/// one does.
#[must_use]
pub fn text(data: &[u8]) -> &[u8] {
    data.strip_suffix(b"\n").unwrap_or(data)
}

/// `data` written as one packet onto `written`.
///
/// # Errors
///
/// [`Error::Oversized`] for data a packet cannot hold.
pub fn write(written: &mut Vec<u8>, data: &[u8]) -> Result<(), Error> {
    let length = data.len() + 4;
    if length > LARGEST {
        return Err(Error::Oversized { length });
    }
    written.extend_from_slice(format!("{length:04x}").as_bytes());
    written.extend_from_slice(data);
    Ok(())
}

/// `buffer` filled from `input` as far as it goes: how many bytes came, all
/// of them unless the stream ended first. A read the input says was
/// interrupted is read again.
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
