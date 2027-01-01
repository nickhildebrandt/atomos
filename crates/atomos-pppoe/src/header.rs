// SPDX-License-Identifier: Apache-2.0

//! The PPPoE header both stages share (RFC 2516 section 4): version and
//! type, one each, a code, the session's identifier, and the length of what
//! follows -- read and written once, for the discovery stage's packets and
//! the session stage's alike.

/// Version 1 and type 1, in one byte, as RFC 2516 fixes them.
const VERSION_AND_TYPE: u8 = 0x11;

/// The header's length.
pub const LENGTH: usize = 6;

/// The most bytes a PPPoE packet is, its header included: Ethernet's
/// maximum payload of 1500 octets (RFC 2516 section 7) -- every discovery
/// packet's, and a session packet's where no larger payload was agreed.
pub const LONGEST: usize = 1500;

/// The most bytes a session packet is where RFC 4638's PPP-Max-Payload of
/// 1500 was agreed: a PPP payload of PPP's default MRU, its two-byte
/// protocol field and this header, an Ethernet payload of 1508 (RFC 4638
/// section 5.1).
pub const LONGEST_LARGER: usize = crate::ppp::lcp::DEFAULT_MRU as usize + 2 + LENGTH;

atomos_error::error! {
    /// A payload longer than a header's length field says: more than 65535
    /// bytes.
    #[error("a PPPoE payload of {length} bytes, where its header can say 65535 at the most")]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Overlong {
        /// How long it was.
        pub length: usize,
    }
}

atomos_error::error! {
    /// A header that cannot be read.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Error {
        /// Shorter than the header.
        #[error("a PPPoE packet of {length} bytes is shorter than its header of 6")]
        Short {
            /// How long it was.
            length: usize,
        },
        /// Another version or type than the one there is.
        #[error("a PPPoE packet of version and type {found:#04x}, not 0x11")]
        Version {
            /// The byte found.
            found: u8,
        },
        /// A length past the end of what arrived.
        #[error("a PPPoE packet says it carries {said} bytes, and {left} follow its header")]
        Length {
            /// The length the header says.
            said: usize,
            /// What followed it.
            left: usize,
        },
    }
}

/// The code, the session and what the header says follows it -- what
/// arrived after that is the Ethernet frame's padding, and is not read.
///
/// # Errors
///
/// [`Error`], for a packet too short, of another version, or longer than
/// what arrived.
pub fn read(packet: &[u8]) -> Result<(u8, u16, &[u8]), Error> {
    let (code, session, said, rest) = fields(packet)?;
    let body = rest.get(..said).ok_or(Error::Length {
        said,
        left: rest.len(),
    })?;
    Ok((code, session, body))
}

/// The code, the session and what was kept of what the header says follows
/// it: a capture's record of a frame cut by its snapshot length holds less
/// than its header says, which is read as far as it goes.
///
/// # Errors
///
/// [`Error`], for a packet shorter than its header, or of another version.
pub fn read_kept(packet: &[u8]) -> Result<(u8, u16, &[u8]), Error> {
    let (code, session, said, rest) = fields(packet)?;
    Ok((code, session, rest.get(..said).unwrap_or(rest)))
}

/// The header's code and session, the length it says, and the bytes after
/// it.
fn fields(packet: &[u8]) -> Result<(u8, u16, usize, &[u8]), Error> {
    let (header, rest) = packet.split_first_chunk::<LENGTH>().ok_or(Error::Short {
        length: packet.len(),
    })?;
    let [
        version,
        code,
        session_high,
        session_low,
        length_high,
        length_low,
    ] = *header;
    if version != VERSION_AND_TYPE {
        return Err(Error::Version { found: version });
    }
    let said = usize::from(u16::from_be_bytes([length_high, length_low]));
    Ok((
        code,
        u16::from_be_bytes([session_high, session_low]),
        said,
        rest,
    ))
}

/// The header for `code` in `session` of a payload `length` bytes long:
/// the one writer of a header, whatever follows it.
///
/// # Errors
///
/// [`Overlong`], for a `length` the header's sixteen bits cannot say.
pub(crate) fn written(code: u8, session: u16, length: usize) -> Result<[u8; LENGTH], Overlong> {
    let [length_high, length_low] = u16::try_from(length)
        .map_err(|_| Overlong { length })?
        .to_be_bytes();
    let [session_high, session_low] = session.to_be_bytes();
    Ok([
        VERSION_AND_TYPE,
        code,
        session_high,
        session_low,
        length_high,
        length_low,
    ])
}

/// The header for `code` in `session`, and `body` after it.
///
/// # Panics
///
/// Where `body` is longer than a header can say: what is written here is
/// atomos's own, an Ethernet frame's worth at the most.
#[must_use]
pub fn write(code: u8, session: u16, body: &[u8]) -> Vec<u8> {
    let header = written(code, session, body.len())
        .unwrap_or_else(|_| unreachable!("a PPPoE packet atomos writes fits an Ethernet frame"));
    [&header[..], body].concat()
}

#[cfg(test)]
mod tests {
    use proptest::collection::vec;
    use proptest::num::{u8 as byte, u16 as word};

    use super::{Error, read, read_kept, write};

    #[test]
    #[should_panic(expected = "a PPPoE packet atomos writes fits an Ethernet frame")]
    fn a_body_longer_than_the_length_field_holds_is_never_written() {
        let _ = write(0, 1, &vec![0; 70_000]);
    }

    #[test]
    fn a_header_too_short_of_another_version_or_too_long_is_refused() {
        assert_eq!(read(&[0x11, 0, 0, 1, 0]), Err(Error::Short { length: 5 }));
        assert_eq!(
            read(&[0x21, 0x09, 0, 0, 0, 0]),
            Err(Error::Version { found: 0x21 })
        );
        assert_eq!(
            read(&[0x11, 0x09, 0, 0, 0, 3, 1, 2]),
            Err(Error::Length { said: 3, left: 2 })
        );
        for (error, said) in [
            (
                Error::Short { length: 5 },
                "a PPPoE packet of 5 bytes is shorter than its header of 6",
            ),
            (
                Error::Version { found: 0x21 },
                "a PPPoE packet of version and type 0x21, not 0x11",
            ),
            (
                Error::Length { said: 3, left: 2 },
                "a PPPoE packet says it carries 3 bytes, and 2 follow its header",
            ),
        ] {
            assert_eq!(error.to_string(), said);
        }
        // What follows the length it says is padding, and not read.
        assert_eq!(
            read(&[0x11, 0x65, 0, 7, 0, 1, 9, 0, 0, 0]),
            Ok((0x65, 7, &[9][..]))
        );
    }

    /// Verifies: REQ-NET-842. Technique: boundary. Oracle: specification
    /// (RFC 2516 section 4: the length field says what follows the header).
    #[test]
    fn a_packet_cut_short_is_read_as_far_as_it_was_kept() {
        assert_eq!(
            read_kept(&[0x11, 0, 0, 7, 0, 4, 1, 2]),
            Ok((0, 7, &[1, 2][..]))
        );
        assert_eq!(
            read_kept(&[0x11, 0, 0, 7, 0, 1, 1, 2]),
            Ok((0, 7, &[1][..]))
        );
        assert_eq!(
            read_kept(&[0x21, 0, 0, 7, 0, 0]),
            Err(Error::Version { found: 0x21 })
        );
        assert_eq!(read_kept(&[0x11]), Err(Error::Short { length: 1 }));
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// What is written is read back, whatever padding follows it.
        #[test]
        fn a_header_written_is_read_back(
            code in byte::ANY,
            session in word::ANY,
            body in vec(byte::ANY, 0..200),
            padding in vec(byte::ANY, 0..40),
        ) {
            let mut packet = write(code, session, &body);
            packet.extend(&padding);
            proptest::prop_assert_eq!(read(&packet), Ok((code, session, body.as_slice())));
            let _ = read(&padding);
        }
    }
}
