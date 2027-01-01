// SPDX-License-Identifier: Apache-2.0

//! A UDP datagram (RFC 768): its header of eight bytes -- the ports, the
//! length of header and data, and the checksum over a pseudo-header and the
//! datagram -- and the data its length says, as far as the bytes go.
//!
//! The pseudo-header is the network's: [`crate::checksum::ipv4_pseudo_header`]
//! or [`crate::checksum::ipv6_pseudo_header`], summed by the caller, who
//! knows the addresses. A checksum of nought says over IPv4 that none was
//! computed; a computed nought is sent as all ones ([`Header::sealed`]).

use crate::checksum::Sum;

/// The header's length.
pub const HEADER: usize = 8;

/// A UDP header's fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    /// The sender's port.
    pub source_port: u16,
    /// The receiver's port.
    pub destination_port: u16,
    /// The length of the header and the data.
    pub length: u16,
    /// The checksum, nought where none was computed.
    pub checksum: u16,
}

impl Header {
    /// Its eight bytes, as the wire has them.
    #[must_use]
    pub fn bytes(&self) -> [u8; HEADER] {
        let words = [
            self.source_port,
            self.destination_port,
            self.length,
            self.checksum,
        ];
        let mut bytes = [0; HEADER];
        for (place, byte) in bytes
            .iter_mut()
            .zip(words.into_iter().flat_map(u16::to_be_bytes))
        {
            *place = byte;
        }
        bytes
    }

    /// The header with the checksum that holds over `pseudo_header`, the
    /// network's pseudo-header summed, itself and `data`: a computed nought
    /// sent as all ones, as RFC 768 says.
    #[must_use]
    pub fn sealed(self, pseudo_header: Sum, data: &[u8]) -> Self {
        let unsealed = Self {
            checksum: 0,
            ..self
        };
        let checksum = pseudo_header.then(&unsealed.bytes()).then(data).checksum();
        Self {
            checksum: if checksum == 0 { 0xffff } else { checksum },
            ..self
        }
    }

    /// The datagram of this header and `data`, every field as it is.
    #[must_use]
    pub fn write(&self, data: &[u8]) -> Vec<u8> {
        let mut datagram = Vec::with_capacity(HEADER + data.len());
        datagram.extend(self.bytes());
        datagram.extend(data);
        datagram
    }
}

/// A UDP datagram as read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Datagram<'a> {
    /// Its header.
    pub header: Header,
    /// Its data, as far as the bytes go and no further than its length.
    pub data: &'a [u8],
}

impl Datagram<'_> {
    /// Whether the bytes held all its length says.
    #[must_use]
    #[inline]
    pub fn whole(&self) -> bool {
        HEADER + self.data.len() == usize::from(self.header.length)
    }

    /// Whether its checksum holds over `pseudo_header`, the network's
    /// pseudo-header summed, and the datagram as read.
    #[must_use]
    pub fn checksum_holds(&self, pseudo_header: Sum) -> bool {
        pseudo_header
            .then(&self.header.bytes())
            .then(self.data)
            .holds()
    }
}

atomos_error::error! {
    /// Why bytes are no UDP datagram.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Error {
        /// Fewer bytes than the header.
        #[error("{0} bytes are shorter than UDP's header of 8")]
        Short(usize),
        /// A length below the header's: the header as read, for a reader that
        /// says such a datagram rather than passing it over -- whose data is
        /// then whatever follows the header.
        #[error("a UDP datagram of {} bytes in all, shorter than its header of 8", .0.length)]
        Length(Header),
    }
}

/// The UDP datagram `bytes` begin with.
///
/// # Errors
///
/// [`Error`]: fewer bytes than the header, or a length below it.
#[inline]
pub fn read(bytes: &[u8]) -> Result<Datagram<'_>, Error> {
    let (header, rest) = bytes
        .split_first_chunk::<HEADER>()
        .ok_or(Error::Short(bytes.len()))?;
    let [
        source_high,
        source_low,
        destination_high,
        destination_low,
        length_high,
        length_low,
        checksum_high,
        checksum_low,
    ] = *header;
    let header = Header {
        source_port: u16::from_be_bytes([source_high, source_low]),
        destination_port: u16::from_be_bytes([destination_high, destination_low]),
        length: u16::from_be_bytes([length_high, length_low]),
        checksum: u16::from_be_bytes([checksum_high, checksum_low]),
    };
    let data = usize::from(header.length)
        .checked_sub(HEADER)
        .ok_or(Error::Length(header))?;
    Ok(Datagram {
        header,
        data: rest.get(..data).unwrap_or(rest),
    })
}
