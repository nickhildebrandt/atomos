// SPDX-License-Identifier: Apache-2.0

//! The control packets of LCP and of the network control protocols that
//! share its form (RFC 1661 section 5, RFC 1332, RFC 5072): a code, an
//! identifier, a length, and the data, read and written. What follows the
//! length is the link's padding (RFC 1661 section 5), and is not read.

/// The codes (RFC 1661 sections 5.1 to 5.8, RFC 1570 sections 2.1 and 2.2):
/// an NCP has the first seven alone.
pub mod code {
    /// Configure-Request.
    pub const CONFIGURE_REQUEST: u8 = 1;
    /// Configure-Ack.
    pub const CONFIGURE_ACK: u8 = 2;
    /// Configure-Nak.
    pub const CONFIGURE_NAK: u8 = 3;
    /// Configure-Reject.
    pub const CONFIGURE_REJECT: u8 = 4;
    /// Terminate-Request.
    pub const TERMINATE_REQUEST: u8 = 5;
    /// Terminate-Ack.
    pub const TERMINATE_ACK: u8 = 6;
    /// Code-Reject.
    pub const CODE_REJECT: u8 = 7;
    /// Protocol-Reject, LCP's alone.
    pub const PROTOCOL_REJECT: u8 = 8;
    /// Echo-Request, LCP's alone.
    pub const ECHO_REQUEST: u8 = 9;
    /// Echo-Reply, LCP's alone.
    pub const ECHO_REPLY: u8 = 10;
    /// Discard-Request, LCP's alone.
    pub const DISCARD_REQUEST: u8 = 11;
    /// Identification, LCP's alone (RFC 1570).
    pub const IDENTIFICATION: u8 = 12;
    /// Time-Remaining, LCP's alone (RFC 1570).
    pub const TIME_REMAINING: u8 = 13;
}

/// The length of the header before the data: what a Challenge's or a
/// Response's room for its Name is reckoned with ([`super::chap::LONGEST_NAME`]).
pub(crate) const HEADER: usize = 4;

/// A control packet, read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Packet<'a> {
    /// What it is ([`code`]).
    pub code: u8,
    /// What matches a reply to its request.
    pub identifier: u8,
    /// What follows the header, as long as the length says.
    pub data: &'a [u8],
}

/// A control packet that cannot be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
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
        code,
        identifier,
        data,
    })
}

/// The control packet `code` with `identifier` and `data`.
///
/// # Panics
///
/// Where `data` is longer than a length field can say: what atomos writes
/// fits a link's MRU.
#[must_use]
pub fn write(code: u8, identifier: u8, data: &[u8]) -> Vec<u8> {
    let length = u16::try_from(HEADER + data.len())
        .unwrap_or_else(|_| unreachable!("a control packet atomos writes fits a link's MRU"));
    let mut packet = Vec::with_capacity(HEADER + data.len());
    packet.extend([code, identifier]);
    packet.extend(length.to_be_bytes());
    packet.extend(data);
    packet
}

#[cfg(test)]
mod tests {
    use proptest::collection::vec;
    use proptest::num::u8 as byte;

    use super::{Error, Packet, read, write};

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
                code: 9,
                identifier: 7,
                data: &[0xaa]
            })
        );
    }

    #[test]
    #[should_panic(expected = "a control packet atomos writes fits a link's MRU")]
    fn a_packet_longer_than_its_length_field_says_is_never_written() {
        let _ = write(1, 1, &vec![0; 70_000]);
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
            let mut packet = write(code, identifier, &data);
            packet.extend(&padding);
            proptest::prop_assert_eq!(read(&packet), Ok(Packet { code, identifier, data: &data }));
            let _ = read(&data);
        }
    }
}
