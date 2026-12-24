// SPDX-License-Identifier: Apache-2.0

//! PPPoE's session stage (RFC 2516 section 6): a PPP packet in the session
//! a PADS named, under a header whose code is nought, read and written.

use crate::header;

/// A session packet, read: the session it is in and the PPP packet it
/// carries -- its protocol field and what follows (RFC 1661 section 2,
/// without the HDLC address and control bytes, which PPPoE leaves out).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Packet<'a> {
    /// The session.
    pub session: u16,
    /// The PPP packet.
    pub ppp: &'a [u8],
}

/// A session packet that cannot be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// The header could not be read.
    #[error(transparent)]
    Header(#[from] header::Error),
    /// A code other than nought, which every session packet has.
    #[error("a PPPoE session packet of code {found:#04x}, not 0x00")]
    Code {
        /// The byte found.
        found: u8,
    },
}

/// The session packet `payload` is: an Ethernet frame's of
/// [`crate::ethernet::SESSION`].
///
/// # Errors
///
/// [`Error`], for a header that cannot be read or a code that is not
/// nought.
pub fn read(payload: &[u8]) -> Result<Packet<'_>, Error> {
    let (code, session, ppp) = header::read(payload)?;
    if code != 0 {
        return Err(Error::Code { found: code });
    }
    Ok(Packet { session, ppp })
}

/// The session packet that carries `ppp` in `session`.
#[must_use]
pub fn write(session: u16, ppp: &[u8]) -> Vec<u8> {
    header::write(0, session, ppp)
}

#[cfg(test)]
mod tests {
    use proptest::collection::vec;
    use proptest::num::{u8 as byte, u16 as word};

    use super::{Error, Packet, read, write};
    use crate::header;

    #[test]
    fn a_session_packet_of_another_code_or_a_broken_header_is_refused() {
        assert_eq!(
            read(&[0x11, 0x07, 0, 1, 0, 0]),
            Err(Error::Code { found: 0x07 })
        );
        assert_eq!(
            Error::Code { found: 0x07 }.to_string(),
            "a PPPoE session packet of code 0x07, not 0x00"
        );
        assert_eq!(
            read(&[0x11]),
            Err(Error::Header(header::Error::Short { length: 1 }))
        );
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// What is written is read back as it was written.
        #[test]
        fn a_session_packet_written_is_read_back(
            session in word::ANY,
            ppp in vec(byte::ANY, 0..200),
        ) {
            let written = write(session, &ppp);
            proptest::prop_assert_eq!(read(&written), Ok(Packet { session, ppp: &ppp }));
        }
    }
}
