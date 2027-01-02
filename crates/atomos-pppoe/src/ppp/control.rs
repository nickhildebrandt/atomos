// SPDX-License-Identifier: Apache-2.0

//! The control packets of LCP and of the network control protocols that
//! share its form (RFC 1661 section 5, RFC 1332, RFC 5072): a code, an
//! identifier, a length, and the data, read and written. What follows the
//! length is the link's padding (RFC 1661 section 5), and is not read.

use super::Unfitting;

/// A control packet's code (RFC 1661 section 5): what the packet is, in
/// its protocol's numbering -- LCP's, an NCP's, PAP's or CHAP's, which give
/// one byte different senses. Every byte is a code on the wire: one the
/// protocol does not know is answered with a Code-Reject (RFC 1661 section
/// 5.6), so none is refused when read, and the type is the protocol's word
/// for the byte -- never an identifier, which sits beside it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Code(u8);

impl Code {
    /// The code `byte` is.
    #[must_use]
    pub const fn new(byte: u8) -> Self {
        Self(byte)
    }

    /// The byte it is on the wire.
    #[must_use]
    pub const fn byte(self) -> u8 {
        self.0
    }
}

/// The codes (RFC 1661 sections 5.1 to 5.8, RFC 1570 sections 2.1 and 2.2):
/// an NCP has the first seven alone.
pub mod code {
    use super::Code;

    /// Configure-Request.
    pub const CONFIGURE_REQUEST: Code = Code::new(1);
    /// Configure-Ack.
    pub const CONFIGURE_ACK: Code = Code::new(2);
    /// Configure-Nak.
    pub const CONFIGURE_NAK: Code = Code::new(3);
    /// Configure-Reject.
    pub const CONFIGURE_REJECT: Code = Code::new(4);
    /// Terminate-Request.
    pub const TERMINATE_REQUEST: Code = Code::new(5);
    /// Terminate-Ack.
    pub const TERMINATE_ACK: Code = Code::new(6);
    /// Code-Reject.
    pub const CODE_REJECT: Code = Code::new(7);
    /// Protocol-Reject, LCP's alone.
    pub const PROTOCOL_REJECT: Code = Code::new(8);
    /// Echo-Request, LCP's alone.
    pub const ECHO_REQUEST: Code = Code::new(9);
    /// Echo-Reply, LCP's alone.
    pub const ECHO_REPLY: Code = Code::new(10);
    /// Discard-Request, LCP's alone.
    pub const DISCARD_REQUEST: Code = Code::new(11);
    /// Identification, LCP's alone (RFC 1570).
    pub const IDENTIFICATION: Code = Code::new(12);
    /// Time-Remaining, LCP's alone (RFC 1570).
    pub const TIME_REMAINING: Code = Code::new(13);
}

/// The length of the header before the data: what a Challenge's or a
/// Response's room for its Name is reckoned with ([`super::chap::LONGEST_NAME`]).
pub(crate) const HEADER: usize = 4;

/// The most bytes a control packet is: what its Length field says at the
/// most (RFC 1661 section 5).
const LONGEST: usize = 65_535;

/// A control packet, read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Packet<'a> {
    /// What it is ([`code`]).
    pub code: Code,
    /// What matches a reply to its request.
    pub identifier: u8,
    /// What follows the header, as long as the length says.
    pub data: &'a [u8],
}

atomos_error::error! {
    /// A control packet that cannot be read.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Error {
        /// Shorter than its header.
        #[error("a PPP control packet of {length} bytes is shorter than its header of 4")]
        Short {
            /// How long it was.
            length: usize,
        },
        /// A length shorter than the header, or past what arrived.
        #[error("a PPP control packet says it is {said} bytes long, and {length} arrived")]
        Length {
            /// The length it says.
            said: usize,
            /// What arrived.
            length: usize,
        },
    }
}

/// The control packet `information` is: a PPP packet's after its protocol
/// field.
///
/// # Errors
///
/// [`Error`], for a packet shorter than its header, or a length shorter
/// than the header or past its end.
pub fn read(information: &[u8]) -> Result<Packet<'_>, Error> {
    let length = information.len();
    let [code, identifier, high, low] = *information
        .first_chunk::<HEADER>()
        .ok_or(Error::Short { length })?;
    let said = usize::from(u16::from_be_bytes([high, low]));
    let data = information
        .get(HEADER..said)
        .ok_or(Error::Length { said, length })?;
    Ok(Packet {
        code: Code::new(code),
        identifier,
        data,
    })
}

/// How long the control packet is whose data is `data` bytes long.
#[must_use]
pub const fn length(data: usize) -> usize {
    data.saturating_add(HEADER)
}

/// The header of the control packet `code` with `identifier`, `length`
/// bytes long: the one writer of it, for a packet written whole or in
/// place.
const fn header(code: Code, identifier: u8, length: u16) -> [u8; HEADER] {
    let [high, low] = length.to_be_bytes();
    [code.0, identifier, high, low]
}

/// The control packet `code` with `identifier`, written into `packet`,
/// which is as long as the whole packet ([`length`]): its header written,
/// its Length the slice's, and what follows it handed back for the data.
///
/// # Errors
///
/// [`Unfitting`], for a slice shorter than the header or longer than the
/// Length field can say.
pub fn write_into(code: Code, identifier: u8, packet: &mut [u8]) -> Result<&mut [u8], Unfitting> {
    let unfitting = Unfitting {
        length: packet.len(),
        least: HEADER,
        most: LONGEST,
    };
    let length = u16::try_from(packet.len()).map_err(|_| unfitting)?;
    let (head, data) = packet.split_first_chunk_mut::<HEADER>().ok_or(unfitting)?;
    *head = header(code, identifier, length);
    Ok(data)
}

/// The control packet `code` with `identifier` and `data`: a packet
/// without a secret, its header as the slice form writes it.
///
/// # Panics
///
/// Where `data` is longer than a length field can say: what atomos writes
/// fits a link's MRU.
#[must_use]
pub fn write(code: Code, identifier: u8, data: &[u8]) -> Vec<u8> {
    let length = u16::try_from(length(data.len()))
        .unwrap_or_else(|_| unreachable!("a control packet atomos writes fits a link's MRU"));
    [&header(code, identifier, length)[..], data].concat()
}

#[cfg(test)]
mod tests {
    use proptest::collection::vec;
    use proptest::num::u8 as byte;

    use super::{Code, Error, Packet, code, length, read, write, write_into};
    use crate::ppp::Unfitting;

    /// Verifies: REQ-NET-109. Technique: boundary. Oracle: specification.
    /// A control packet is written into a slice of its own length, its
    /// Length field the slice's: slices of 3, 4, 65535 and 65536 bytes (RFC
    /// 1661 section 5: the Length counts the Code, Identifier, Length and
    /// Data fields, in sixteen bits).
    #[test]
    fn a_packet_is_written_into_a_slice_of_its_length_its_length_field_the_slice_s() {
        let mut packet = vec![0; length(2)];
        let data = write_into(code::ECHO_REQUEST, 7, &mut packet).expect("its length");
        data.copy_from_slice(b"hi");
        assert_eq!(packet, write(code::ECHO_REQUEST, 7, b"hi"));
        assert_eq!(packet[..4], [9, 7, 0, 6]);
        let mut header = [0; 4];
        assert_eq!(
            write_into(code::TERMINATE_ACK, 1, &mut header),
            Ok(&mut [][..])
        );
        assert_eq!(header, [6, 1, 0, 4]);
        let mut longest = vec![0; 65_535];
        assert!(write_into(code::CONFIGURE_REQUEST, 1, &mut longest).is_ok());
        assert_eq!(longest[2..4], [0xff, 0xff]);
        for wrong in [3, 65_536] {
            assert_eq!(
                write_into(code::CONFIGURE_REQUEST, 1, &mut vec![0; wrong]),
                Err(Unfitting {
                    length: wrong,
                    least: 4,
                    most: 65_535
                })
            );
        }
    }

    /// Verifies: REQ-NET-109. Technique: boundary. Oracle: specification.
    /// A code is the protocol's byte, whatever it is: 0, 13 and 255 (RFC
    /// 1661 sections 5 and 5.6: a code not known is Code-Rejected, not
    /// refused as unreadable).
    #[test]
    fn every_byte_is_a_code_and_is_read_as_it_came() {
        for byte in [0, 13, u8::MAX] {
            assert_eq!(Code::new(byte).byte(), byte);
            assert_eq!(
                read(&[byte, 1, 0, 4]).map(|packet| packet.code),
                Ok(Code::new(byte))
            );
        }
        assert_eq!(code::TIME_REMAINING, Code::new(13));
    }

    #[test]
    fn a_packet_too_short_or_whose_length_does_not_fit_is_refused() {
        assert_eq!(read(&[1, 1, 0]), Err(Error::Short { length: 3 }));
        assert_eq!(
            read(&[1, 1, 0, 3]),
            Err(Error::Length { said: 3, length: 4 })
        );
        assert_eq!(
            read(&[1, 1, 0, 6, 0]),
            Err(Error::Length { said: 6, length: 5 })
        );
        assert_eq!(
            Error::Short { length: 3 }.to_string(),
            "a PPP control packet of 3 bytes is shorter than its header of 4"
        );
        assert_eq!(
            Error::Length { said: 6, length: 5 }.to_string(),
            "a PPP control packet says it is 6 bytes long, and 5 arrived"
        );
        // What follows the length is padding.
        assert_eq!(
            read(&[9, 7, 0, 5, 0xaa, 0, 0]),
            Ok(Packet {
                code: code::ECHO_REQUEST,
                identifier: 7,
                data: &[0xaa]
            })
        );
    }

    #[test]
    #[should_panic(expected = "a control packet atomos writes fits a link's MRU")]
    fn a_packet_longer_than_its_length_field_says_is_never_written() {
        let _ = write(code::CONFIGURE_REQUEST, 1, &vec![0; 70_000]);
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// What is written is read back, whatever padding follows, and
        /// whatever arrives is read or refused, never a panic.
        #[test]
        fn a_packet_written_is_read_back(
            code in byte::ANY,
            identifier in byte::ANY,
            data in vec(byte::ANY, 0..100),
            padding in vec(byte::ANY, 0..10),
        ) {
            let code = Code::new(code);
            let mut packet = write(code, identifier, &data);
            packet.extend(&padding);
            proptest::prop_assert_eq!(read(&packet), Ok(Packet { code, identifier, data: &data }));
            let _ = read(&data);
        }
    }
}
