// SPDX-License-Identifier: Apache-2.0

//! A TCP segment (RFC 9293 section 3.1): its header of twenty bytes -- the
//! ports, the sequence and acknowledgement numbers, the data offset, the
//! flags, the window, the checksum and the urgent pointer -- its options,
//! and what follows them. How long the segment is, the network's packet
//! says: the reader takes the bytes it is given as the segment.
//!
//! The options are read as RFC 9293 section 3.1 lays them out ([`options`]):
//! kind 0 ends the list, kind 1 is a byte alone, and every other kind says
//! its length, two bytes at least, within the header.

use crate::checksum::Sum;

/// The least header: twenty bytes, no options.
pub const LEAST_HEADER: usize = 20;

/// The flag FIN: the sender's last.
pub const FIN: u8 = 0x01;
/// The flag SYN: a connection asked for.
pub const SYN: u8 = 0x02;
/// The flag RST: a reset.
pub const RST: u8 = 0x04;
/// The flag PSH: the data pushed.
pub const PSH: u8 = 0x08;
/// The flag ACK: the acknowledgement number is one.
pub const ACK: u8 = 0x10;

/// The kind of the option that ends the list.
pub const END: u8 = 0;
/// The kind of the option that is a byte alone, aligning what follows.
pub const NO_OPERATION: u8 = 1;
/// The kind of the maximum segment size (RFC 9293 section 3.2).
pub const MAXIMUM_SEGMENT_SIZE: u8 = 2;
/// The kind of the window scale (RFC 7323 section 2.2).
pub const WINDOW_SCALE: u8 = 3;
/// The kind of selective acknowledgements permitted (RFC 2018).
pub const SELECTIVE_ACKNOWLEDGEMENTS: u8 = 4;
/// The kind of the timestamps (RFC 7323 section 3.2).
pub const TIMESTAMPS: u8 = 8;

/// A TCP header's fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    /// The sender's port.
    pub source_port: u16,
    /// The receiver's port.
    pub destination_port: u16,
    /// The sequence number.
    pub sequence: u32,
    /// The acknowledgement number.
    pub acknowledgement: u32,
    /// The data offset: the header's length in words of four bytes, four
    /// bits.
    pub header_words: u8,
    /// The four bits after the data offset, reserved (RFC 9293 section
    /// 3.1): written and read as they are, so that a forged header can set
    /// them and a header read is written again as it came.
    pub reserved: u8,
    /// The flags: [`FIN`], [`SYN`], [`RST`], [`PSH`], [`ACK`] and the rest
    /// of the byte.
    pub flags: u8,
    /// The window.
    pub window: u16,
    /// The checksum.
    pub checksum: u16,
    /// The urgent pointer.
    pub urgent: u16,
}

impl Header {
    /// The header's length in bytes, as its data offset says.
    #[must_use]
    pub fn length(&self) -> usize {
        usize::from(self.header_words & 0x0f) * 4
    }

    /// Whether it carries every flag of `flags`.
    #[must_use]
    pub fn has(&self, flags: u8) -> bool {
        self.flags & flags == flags
    }

    /// Its twenty fixed bytes, as the wire has them.
    #[must_use]
    pub fn bytes(&self) -> [u8; LEAST_HEADER] {
        let mut bytes = [0; LEAST_HEADER];
        let fields: [&[u8]; 8] = [
            &self.source_port.to_be_bytes(),
            &self.destination_port.to_be_bytes(),
            &self.sequence.to_be_bytes(),
            &self.acknowledgement.to_be_bytes(),
            &[
                (self.header_words & 0x0f) << 4 | (self.reserved & 0x0f),
                self.flags,
            ],
            &self.window.to_be_bytes(),
            &self.checksum.to_be_bytes(),
            &self.urgent.to_be_bytes(),
        ];
        let mut rest = bytes.as_mut_slice();
        for field in fields {
            let (into, after) = rest.split_at_mut(field.len());
            into.copy_from_slice(field);
            rest = after;
        }
        bytes
    }

    /// The header with the checksum that holds over `pseudo_header`, the
    /// network's pseudo-header summed, itself, `options` and `data`.
    #[must_use]
    pub fn sealed(self, pseudo_header: Sum, options: &[u8], data: &[u8]) -> Self {
        let unsealed = Self {
            checksum: 0,
            ..self
        };
        Self {
            checksum: pseudo_header
                .then(&unsealed.bytes())
                .then(options)
                .then(data)
                .checksum(),
            ..self
        }
    }

    /// The segment of this header, `options` and `data`, every field as it
    /// is.
    #[must_use]
    pub fn write(&self, options: &[u8], data: &[u8]) -> Vec<u8> {
        let mut segment = Vec::with_capacity(LEAST_HEADER + options.len() + data.len());
        segment.extend(self.bytes());
        segment.extend(options);
        segment.extend(data);
        segment
    }
}

/// A TCP segment as read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Segment<'a> {
    /// Its header.
    pub header: Header,
    /// Its options: the header's bytes after its twenty fixed ones.
    pub options: &'a [u8],
    /// What follows the header.
    pub data: &'a [u8],
}

impl Segment<'_> {
    /// Whether its checksum holds over `pseudo_header`, the network's
    /// pseudo-header summed, and the segment as read.
    #[must_use]
    pub fn checksum_holds(&self, pseudo_header: Sum) -> bool {
        pseudo_header
            .then(&self.header.bytes())
            .then(self.options)
            .then(self.data)
            .holds()
    }
}

/// Why bytes are no TCP segment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// Fewer bytes than twenty, or than the header's length.
    #[error("{0} bytes are shorter than the TCP header")]
    Short(usize),
    /// A data offset below twenty bytes.
    #[error("a TCP header of {0} bytes, shorter than 20")]
    HeaderLength(usize),
}

/// The TCP segment `bytes` are.
///
/// # Errors
///
/// [`Error`]: a header too short or cut off.
pub fn read(bytes: &[u8]) -> Result<Segment<'_>, Error> {
    let short = || Error::Short(bytes.len());
    // The data offset is judged as soon as its byte is there: a header
    // shorter than twenty bytes is refused however few bytes follow.
    if let Some(offset) = bytes.get(12) {
        let length = usize::from(offset >> 4) * 4;
        if length < LEAST_HEADER {
            return Err(Error::HeaderLength(length));
        }
    }
    let (fixed, rest) = bytes
        .split_first_chunk::<LEAST_HEADER>()
        .ok_or_else(short)?;
    let [
        source_high,
        source_low,
        destination_high,
        destination_low,
        s0,
        s1,
        s2,
        s3,
        a0,
        a1,
        a2,
        a3,
        offset,
        flags,
        window_high,
        window_low,
        checksum_high,
        checksum_low,
        urgent_high,
        urgent_low,
    ] = *fixed;
    let header = Header {
        source_port: u16::from_be_bytes([source_high, source_low]),
        destination_port: u16::from_be_bytes([destination_high, destination_low]),
        sequence: u32::from_be_bytes([s0, s1, s2, s3]),
        acknowledgement: u32::from_be_bytes([a0, a1, a2, a3]),
        header_words: offset >> 4,
        reserved: offset & 0x0f,
        flags,
        window: u16::from_be_bytes([window_high, window_low]),
        checksum: u16::from_be_bytes([checksum_high, checksum_low]),
        urgent: u16::from_be_bytes([urgent_high, urgent_low]),
    };
    let length = header.length();
    let (options, data) = rest
        .split_at_checked(length - LEAST_HEADER)
        .ok_or_else(short)?;
    Ok(Segment {
        header,
        options,
        data,
    })
}

/// The options of `options`, a header's, each its kind and the bytes after
/// its kind and length -- none for a no-operation -- as far as the list can
/// be read: it ends at the end of the list, at the end of the bytes, and at
/// an option whose length is below two or runs past them.
pub fn options(options: &[u8]) -> impl Iterator<Item = (u8, &[u8])> {
    let mut rest = options;
    std::iter::from_fn(move || {
        let (&kind, after) = rest.split_first()?;
        if kind == END {
            return None;
        }
        if kind == NO_OPERATION {
            rest = after;
            return Some((kind, &[][..]));
        }
        let length = usize::from(*after.first()?);
        let value = after.get(1..length.checked_sub(1).filter(|end| *end >= 1)?)?;
        rest = rest.get(length..)?;
        Some((kind, value))
    })
}

/// The window scale `options` announce (RFC 7323 section 2.2: kind 3, three
/// bytes long, the shift its last), where one is among those [`options`]
/// reads.
#[must_use]
pub fn window_scale(options: &[u8]) -> Option<u8> {
    self::options(options).find_map(|(kind, value)| match (kind, value) {
        (WINDOW_SCALE, &[shift]) => Some(shift),
        _ => None,
    })
}
