// SPDX-License-Identifier: Apache-2.0

//! The Ethernet frame both of PPPoE's stages travel in (RFC 2516 section 3,
//! RFC 894): the destination's hardware address, the source's, the type of
//! what it carries, and that payload, read and written.
//!
//! What a packet socket hands over is the frame without its check sequence,
//! and padded to the shortest frame Ethernet carries: the padding stays in
//! the payload, and the PPPoE header's own length says where what it
//! carries ends.

/// A hardware address, six bytes (IEEE 802).
pub type Address = [u8; 6];

/// Every card on the segment: where a PADI goes (RFC 2516 section 5.1).
pub const BROADCAST: Address = [0xff; 6];

/// The type of PPPoE's discovery stage (RFC 2516 section 4), `ETH_P_PPP_DISC`.
pub const DISCOVERY: u16 = 0x8863;

/// The type of PPPoE's session stage (RFC 2516 section 4), `ETH_P_PPP_SES`.
pub const SESSION: u16 = 0x8864;

/// The length of the header before the payload: two addresses and the type.
const HEADER: usize = 14;

/// A frame as read: its addresses and type, and the payload after them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Frame<'a> {
    /// Where it is sent.
    pub destination: Address,
    /// Who sent it.
    pub source: Address,
    /// What it carries: its type field (IEEE 802.3 clause 3.2.6).
    pub ethertype: u16,
    /// What it carries, padding included.
    pub payload: &'a [u8],
}

/// A frame that cannot be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// Shorter than the header.
    #[error("an Ethernet frame of {length} bytes is shorter than its header of 14")]
    Short {
        /// How long it was.
        length: usize,
    },
}

/// The frame `frame` is.
///
/// # Errors
///
/// [`Error::Short`] for fewer bytes than the header has.
pub fn read(frame: &[u8]) -> Result<Frame<'_>, Error> {
    let short = || Error::Short {
        length: frame.len(),
    };
    let (header, payload) = frame.split_at_checked(HEADER).ok_or_else(short)?;
    let (destination, rest) = header.split_first_chunk::<6>().ok_or_else(short)?;
    let (source, rest) = rest.split_first_chunk::<6>().ok_or_else(short)?;
    let ethertype = rest.first_chunk::<2>().ok_or_else(short)?;
    Ok(Frame {
        destination: *destination,
        source: *source,
        ethertype: u16::from_be_bytes(*ethertype),
        payload,
    })
}

/// A frame from `source` to `destination` that carries `payload` of
/// `ethertype`.
#[must_use]
pub fn write(destination: Address, source: Address, ethertype: u16, payload: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(HEADER + payload.len());
    frame.extend(destination);
    frame.extend(source);
    frame.extend(ethertype.to_be_bytes());
    frame.extend(payload);
    frame
}

/// Whether `address` is one card's own: not the broadcast address, nor a
/// group's -- its first byte's lowest bit (IEEE 802 section 8.2): what a
/// PADO, a PADS and a PADT come from.
#[must_use]
pub fn individual(address: Address) -> bool {
    address[0] & 1 == 0
}

#[cfg(test)]
mod tests {
    use proptest::collection::vec;
    use proptest::num::{u8 as byte, u16 as word};

    use super::{BROADCAST, Error, Frame, individual, read, write};

    #[test]
    fn a_frame_shorter_than_its_header_is_refused_with_its_length() {
        assert_eq!(read(&[0; 13]), Err(Error::Short { length: 13 }));
        assert_eq!(
            Error::Short { length: 13 }.to_string(),
            "an Ethernet frame of 13 bytes is shorter than its header of 14"
        );
        let empty = read(&[0; 14]).expect("a header alone is a frame");
        assert_eq!(empty.payload, b"");
    }

    #[test]
    fn one_card_s_address_is_individual_and_a_group_s_is_not() {
        assert!(individual([0x52, 0x54, 0, 0, 0x0f, 1]));
        assert!(!individual(BROADCAST));
        assert!(!individual([0x01, 0x80, 0xc2, 0, 0, 0]));
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// What is written is read back as it was written, and whatever
        /// arrives -- anybody on the segment can send it -- is read or
        /// refused, never a panic.
        #[test]
        fn a_frame_written_is_read_back(
            destination in proptest::array::uniform6(byte::ANY),
            source in proptest::array::uniform6(byte::ANY),
            ethertype in word::ANY,
            payload in vec(byte::ANY, 0..100),
            noise in vec(byte::ANY, 0..40),
        ) {
            let frame = write(destination, source, ethertype, &payload);
            proptest::prop_assert_eq!(
                read(&frame),
                Ok(Frame { destination, source, ethertype, payload: &payload })
            );
            let _ = read(&noise);
        }
    }
}
