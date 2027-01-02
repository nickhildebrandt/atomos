// SPDX-License-Identifier: Apache-2.0

//! PPPoE's session stage (RFC 2516 section 6): a PPP packet in the session
//! a PADS named, under a header whose code is nought, read and written --
//! and the session's identifier, which neither the reader nor the writer
//! takes where it names no session: nought, or the 0xffff RFC 2516
//! reserves.

use crate::header;

/// The code of every session packet (RFC 2516 section 6).
const CODE: u8 = 0;

/// A PPPoE session's identifier (RFC 2516 section 4): from 1 to 0xfffe.
///
/// RFC 2516 gives the header's `SESSION_ID` nought wherever there is no
/// session -- in a PADI, a PADO, a PADR and a PADS that refuses (sections
/// 5.1 to 5.4) -- so a session that had it could not be told from none;
/// and it reserves 0xffff (section 4). A session packet, the session a
/// PADS confirms and the one a PADT ends carry an `Id`, which holds
/// neither. A discovery packet carries the field as it came
/// ([`crate::discovery::Packet::session`]): there nought is no error, and
/// a reader of a PADS says which reserved value a concentrator sent.
///
/// ```
/// use atomos_pppoe::session::Id;
///
/// assert_eq!(Id::new(0x1234).map(Id::get), Some(0x1234));
/// assert_eq!(Id::new(0), None);
/// assert_eq!(Id::fixed::<1>().get(), 1);
/// ```
///
/// The compiler refuses a fixed identifier that names no session:
///
/// ```compile_fail
/// let _ = atomos_pppoe::session::Id::fixed::<0xffff>();
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Id(u16);

impl Id {
    /// The session `value` names, where it names one: `None` for nought
    /// and 0xffff.
    #[must_use]
    pub const fn new(value: u16) -> Option<Self> {
        if value == 0 || value == u16::MAX {
            None
        } else {
            Some(Self(value))
        }
    }

    /// The session `VALUE` names: the compiler refuses nought and 0xffff.
    #[must_use]
    pub const fn fixed<const VALUE: u16>() -> Self {
        const {
            assert!(
                VALUE != 0 && VALUE != u16::MAX,
                "a session's identifier is neither 0 nor 0xffff"
            );
        }
        Self(VALUE)
    }

    /// Its value, as the header carries it.
    #[must_use]
    pub const fn get(self) -> u16 {
        self.0
    }
}

/// A session packet, read: the session it is in and the PPP packet it
/// carries -- its protocol field and what follows (RFC 1661 section 2,
/// without the HDLC address and control bytes, which PPPoE leaves out).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Packet<'a> {
    /// The session.
    pub session: Id,
    /// The PPP packet.
    pub ppp: &'a [u8],
}

atomos_error::error! {
    /// A session packet that cannot be read.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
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
        /// A session's identifier RFC 2516 gives no session: nought or 0xffff.
        #[error("a PPPoE session packet of session {found:#06x}, which names no session")]
        Session {
            /// The value found.
            found: u16,
        },
    }
}

/// The session packet `payload` is: an Ethernet frame's of
/// PPPoE's session type (`atomos_packet::ethernet::PPPOE_SESSION`).
///
/// # Errors
///
/// [`Error`], for a header that cannot be read, a code that is not nought
/// or a session's identifier that names no session.
pub fn read(payload: &[u8]) -> Result<Packet<'_>, Error> {
    let (code, session, ppp) = header::read(payload)?;
    packet(code, session, ppp)
}

/// The session packet `payload` is, as far as a capture kept it: its PPP
/// packet cut where the capture cut the frame ([`header::read_kept`]).
///
/// # Errors
///
/// [`Error`], for a header too short, of another version, another code
/// than a session's, or a session's identifier that names no session.
pub fn read_kept(payload: &[u8]) -> Result<Packet<'_>, Error> {
    let (code, session, ppp) = header::read_kept(payload)?;
    packet(code, session, ppp)
}

/// The packet a header's `code` and `session` and the `ppp` after them
/// make, where they are a session packet's.
fn packet(code: u8, session: u16, ppp: &[u8]) -> Result<Packet<'_>, Error> {
    if code != CODE {
        return Err(Error::Code { found: code });
    }
    let session = Id::new(session).ok_or(Error::Session { found: session })?;
    Ok(Packet { session, ppp })
}

/// The header of the session packet in `session` that carries a PPP packet
/// of `ppp_length` bytes: what is written before the PPP packet, so that a
/// frame can be written once, in place.
///
/// # Errors
///
/// [`header::Overlong`], for a PPP packet longer than the header's length
/// field says.
pub fn header(session: Id, ppp_length: usize) -> Result<[u8; header::LENGTH], header::Overlong> {
    header::written(CODE, session.get(), ppp_length)
}

/// The session packet that carries `ppp` in `session`.
///
/// # Panics
///
/// Where `ppp` is longer than a header can say: what is written here is
/// atomos's own, an Ethernet frame's worth at the most.
#[must_use]
pub fn write(session: Id, ppp: &[u8]) -> Vec<u8> {
    header::write(CODE, session.get(), ppp)
}

#[cfg(test)]
mod tests {
    use proptest::collection::vec;
    use proptest::num::u8 as byte;

    use super::{Error, Id, Packet, header, read, read_kept, write};
    use crate::header::Overlong;

    /// The session the examples are in.
    const SESSION: Id = Id::fixed::<7>();

    /// Verifies: REQ-NET-842. Technique: partition. Oracle: specification
    /// (RFC 2516 section 4: a session packet's code is nought; its length
    /// says what follows, of which a capture may have kept less).
    #[test]
    fn a_session_packet_a_capture_cut_is_read_as_far_as_it_was_kept() {
        let whole = write(SESSION, &[0x00, 0x21, 0x45, 0, 0, 20]);
        assert_eq!(
            read_kept(&whole[..9]),
            Ok(Packet {
                session: SESSION,
                ppp: &[0x00, 0x21, 0x45]
            })
        );
        assert!(read(&whole[..9]).is_err(), "read whole, it is too short");
        assert_eq!(
            read_kept(&[0x11, 0x07, 0, 1, 0, 0]),
            Err(Error::Code { found: 0x07 })
        );
        assert_eq!(
            read_kept(&[0x11, 0, 0xff, 0xff, 0, 0]),
            Err(Error::Session { found: 0xffff })
        );
    }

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

    /// Verifies: REQ-NET-842, REQ-NET-109. Technique: boundary. Oracle:
    /// specification. A session's identifier is neither nought, which
    /// every discovery packet before a session carries, nor 0xffff, which
    /// is reserved: 0, 1, 0xfffe and 0xffff (RFC 2516 sections 4 and
    /// 5.4).
    #[test]
    fn a_session_is_named_from_1_to_0xfffe_and_a_packet_of_another_value_is_refused() {
        assert_eq!(Id::new(0), None);
        assert_eq!(Id::new(u16::MAX), None);
        for value in [1, 0xfffe] {
            let id = Id::new(value).expect("a session's identifier");
            assert_eq!(id.get(), value);
            let [high, low] = value.to_be_bytes();
            assert_eq!(
                read(&[0x11, 0, high, low, 0, 0]),
                Ok(Packet {
                    session: id,
                    ppp: &[]
                })
            );
        }
        assert_eq!(Id::fixed::<0xfffe>(), Id::new(0xfffe).expect("in range"));
        for value in [0, u16::MAX] {
            let [high, low] = value.to_be_bytes();
            assert_eq!(
                read(&[0x11, 0, high, low, 0, 0]),
                Err(Error::Session { found: value })
            );
        }
        assert_eq!(
            Error::Session { found: 0 }.to_string(),
            "a PPPoE session packet of session 0x0000, which names no session"
        );
    }

    /// Verifies: REQ-NET-109. Technique: boundary. Oracle: specification.
    /// A frame is written once, the header before the PPP packet in place:
    /// a PPP packet of nought bytes, of the most a length field can say,
    /// and of one more (RFC 2516 section 4: version and type 0x11, code 0,
    /// the session, and the length of what follows the header).
    #[test]
    fn a_header_written_alone_is_the_head_of_the_packet_written_whole() {
        assert_eq!(header(SESSION, 3), Ok([0x11, 0, 0, 7, 0, 3]));
        let longest = vec![0x5a; 65_535];
        for ppp in [&[][..], &[0xc0, 0x21, 9][..], &longest[..]] {
            let head = header(SESSION, ppp.len()).expect("a length the header says");
            assert_eq!([&head[..], ppp].concat(), write(SESSION, ppp));
        }
        assert_eq!(header(SESSION, 65_536), Err(Overlong { length: 65_536 }));
        assert_eq!(
            Overlong { length: 65_536 }.to_string(),
            "a PPPoE payload of 65536 bytes, where its header can say 65535 at the most"
        );
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// What is written is read back as it was written.
        #[test]
        fn a_session_packet_written_is_read_back(
            session in 1..u16::MAX,
            ppp in vec(byte::ANY, 0..200),
        ) {
            let session = Id::new(session).expect("from 1 to 0xfffe");
            let written = write(session, &ppp);
            proptest::prop_assert_eq!(read(&written), Ok(Packet { session, ppp: &ppp }));
        }
    }
}
