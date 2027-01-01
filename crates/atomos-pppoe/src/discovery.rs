// SPDX-License-Identifier: Apache-2.0

//! PPPoE's discovery stage (RFC 2516 section 5): the five packets a host and
//! an access concentrator find each other and agree a session with, and the
//! tags they carry (RFC 2516 appendix A, RFC 4638), read and written.
//!
//! A tag the reader does not know is kept as it came, and whoever reads the
//! packet passes it by: RFC 2516 says unknown tags are ignored, and access
//! concentrators carry vendors' own (the Broadband Forum's line
//! identification, TR-101). An End-Of-List tag ends what is read.

use crate::header;

/// What a discovery packet is (RFC 2516 section 5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Code {
    /// PPPoE Active Discovery Initiation: a host looking for a concentrator.
    Initiation,
    /// PPPoE Active Discovery Offer: a concentrator answering.
    Offer,
    /// PPPoE Active Discovery Request: the host asking the one it chose.
    Request,
    /// PPPoE Active Discovery Session-confirmation: the session's
    /// identifier, or a refusal.
    Confirmation,
    /// PPPoE Active Discovery Terminate: the session ended, by either side.
    Termination,
}

impl Code {
    /// The byte it is on the wire.
    #[must_use]
    pub const fn byte(self) -> u8 {
        match self {
            Self::Initiation => 0x09,
            Self::Offer => 0x07,
            Self::Request => 0x19,
            Self::Confirmation => 0x65,
            Self::Termination => 0xa7,
        }
    }

    /// The code `byte` is, where it is one.
    #[must_use]
    pub const fn of(byte: u8) -> Option<Self> {
        Some(match byte {
            0x09 => Self::Initiation,
            0x07 => Self::Offer,
            0x19 => Self::Request,
            0x65 => Self::Confirmation,
            0xa7 => Self::Termination,
            _ => return None,
        })
    }

    /// Its acronym, as RFC 2516 writes it: `PADI`.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Initiation => "PADI",
            Self::Offer => "PADO",
            Self::Request => "PADR",
            Self::Confirmation => "PADS",
            Self::Termination => "PADT",
        }
    }
}

/// The kinds of tag (RFC 2516 appendix A; RFC 4638 section 4).
pub mod tag {
    /// End-Of-List: nothing after it is read.
    pub const END_OF_LIST: u16 = 0x0000;
    /// Service-Name: the service asked for, or offered; empty for any.
    pub const SERVICE_NAME: u16 = 0x0101;
    /// AC-Name: the concentrator's name.
    pub const AC_NAME: u16 = 0x0102;
    /// Host-Uniq: the host's own value, which every answer echoes.
    pub const HOST_UNIQ: u16 = 0x0103;
    /// AC-Cookie: the concentrator's value, echoed in the request.
    pub const AC_COOKIE: u16 = 0x0104;
    /// Vendor-Specific.
    pub const VENDOR_SPECIFIC: u16 = 0x0105;
    /// Relay-Session-Id: a relay's value, echoed in the request.
    pub const RELAY_SESSION_ID: u16 = 0x0110;
    /// PPP-Max-Payload: a PPP payload above 1492 bytes (RFC 4638).
    pub const PPP_MAX_PAYLOAD: u16 = 0x0120;
    /// Service-Name-Error: the service asked for is not offered.
    pub const SERVICE_NAME_ERROR: u16 = 0x0201;
    /// AC-System-Error: the concentrator cannot take the request.
    pub const AC_SYSTEM_ERROR: u16 = 0x0202;
    /// Generic-Error.
    pub const GENERIC_ERROR: u16 = 0x0203;
}

/// One tag: its kind and its value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tag<'a> {
    /// Its kind ([`tag`]).
    pub kind: u16,
    /// Its value.
    pub value: &'a [u8],
}

/// A discovery packet, read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Packet<'a> {
    /// What it is.
    pub code: Code,
    /// The header's `SESSION_ID` as it came: nought in a PADI, a PADO, a
    /// PADR and a PADS that refuses, the session's identifier in a PADS
    /// that confirms one and in a PADT (RFC 2516 sections 5.1 to 5.5). Two
    /// senses in one field, so it is the wire's value: where it names a
    /// session, [`crate::session::Id::new`] takes it, and a value that
    /// names none -- nought, or the reserved 0xffff -- is the reader's to
    /// say.
    pub session: u16,
    /// Its tags, in the order they came, up to an End-Of-List.
    pub tags: Vec<Tag<'a>>,
}

impl<'a> Packet<'a> {
    /// The value of its first tag of `kind`, where it has one.
    #[must_use]
    pub fn tag(&self, kind: u16) -> Option<&'a [u8]> {
        self.tags
            .iter()
            .find(|tag| tag.kind == kind)
            .map(|tag| tag.value)
    }
}

atomos_error::error! {
    /// A discovery packet that cannot be read.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Error {
        /// The header could not be read.
        #[error(transparent)]
        Header(#[from] header::Error),
        /// A code no discovery packet has.
        #[error("a PPPoE discovery packet of code {found:#04x}, which none has")]
        Code {
            /// The byte found.
            found: u8,
        },
        /// A tag that runs past the packet's end.
        #[error("a PPPoE tag of kind {kind:#06x} says {said} bytes, and {left} are left")]
        Tag {
            /// Its kind.
            kind: u16,
            /// The length it says.
            said: usize,
            /// What was left of the packet.
            left: usize,
        },
        /// Bytes after the last tag that are no whole tag's header.
        #[error("a PPPoE discovery packet ends in {left} bytes that are no tag")]
        Trailing {
            /// How many.
            left: usize,
        },
        /// Longer than Ethernet's payload, which every discovery packet
        /// travels in ([`header::LONGEST`]).
        #[error("a PPPoE discovery packet of {length} bytes, where an Ethernet frame carries 1500")]
        Long {
            /// How long its header says it is, the header included.
            length: usize,
        },
    }
}

/// The discovery packet `payload` is: an Ethernet frame's of
/// PPPoE's discovery type (`atomos_packet::ethernet::PPPOE_DISCOVERY`).
///
/// A discovery packet is never longer than Ethernet's maximum payload of
/// 1500 octets, its header included (RFC 2516 section 7): RFC 4638 raises
/// the PPP payload a session negotiates (section 5.1), never a discovery
/// packet's, so one longer is no packet of the protocol and is refused.
///
/// # Errors
///
/// [`Error`], for a header that cannot be read, a code no discovery packet
/// has, a packet longer than an Ethernet frame carries, or a tag that does
/// not fit.
pub fn read(payload: &[u8]) -> Result<Packet<'_>, Error> {
    let (code, session, body) = header::read(payload)?;
    let code = Code::of(code).ok_or(Error::Code { found: code })?;
    let length = header::LENGTH + body.len();
    if length > header::LONGEST {
        return Err(Error::Long { length });
    }
    let mut tags = Vec::new();
    let mut rest = body;
    while let Some((head, after)) = rest.split_first_chunk::<4>() {
        let kind = u16::from_be_bytes([head[0], head[1]]);
        if kind == tag::END_OF_LIST {
            rest = &[];
            break;
        }
        let said = usize::from(u16::from_be_bytes([head[2], head[3]]));
        let (value, next) = after.split_at_checked(said).ok_or(Error::Tag {
            kind,
            said,
            left: after.len(),
        })?;
        tags.push(Tag { kind, value });
        rest = next;
    }
    if !rest.is_empty() {
        return Err(Error::Trailing { left: rest.len() });
    }
    Ok(Packet {
        code,
        session,
        tags,
    })
}

/// The discovery packet `code` in `session` with `tags`, as an Ethernet
/// frame of PPPoE's discovery type carries it.
///
/// # Panics
///
/// Where a tag is longer than its length field can say: the tags atomos
/// writes are its own, a few bytes each.
#[must_use]
pub fn write(code: Code, session: u16, tags: &[Tag<'_>]) -> Vec<u8> {
    let mut body = Vec::new();
    for tag in tags {
        let length = u16::try_from(tag.value.len())
            .unwrap_or_else(|_| unreachable!("a tag atomos writes is a few bytes long"));
        body.extend(tag.kind.to_be_bytes());
        body.extend(length.to_be_bytes());
        body.extend(tag.value);
    }
    header::write(code.byte(), session, &body)
}

#[cfg(test)]
mod tests {
    use proptest::collection::vec;
    use proptest::num::{u8 as byte, u16 as word};
    use proptest::sample::select;

    use super::{Code, Error, Packet, Tag, read, tag, write};
    use crate::header;

    #[test]
    #[should_panic(expected = "a tag atomos writes is a few bytes long")]
    fn a_tag_longer_than_its_length_field_holds_is_never_written() {
        let long = vec![0; 70_000];
        let _ = write(
            Code::Initiation,
            0,
            &[Tag {
                kind: tag::SERVICE_NAME,
                value: &long,
            }],
        );
    }

    const CODES: [Code; 5] = [
        Code::Initiation,
        Code::Offer,
        Code::Request,
        Code::Confirmation,
        Code::Termination,
    ];

    #[test]
    fn every_code_is_its_byte_and_its_acronym() {
        let said: Vec<_> = CODES
            .into_iter()
            .map(|code| (code.byte(), code.word()))
            .collect();
        assert_eq!(
            said,
            [
                (0x09, "PADI"),
                (0x07, "PADO"),
                (0x19, "PADR"),
                (0x65, "PADS"),
                (0xa7, "PADT")
            ]
        );
        for code in CODES {
            assert_eq!(Code::of(code.byte()), Some(code));
        }
        assert_eq!(Code::of(0x00), None);
    }

    #[test]
    fn a_packet_with_an_unknown_code_or_a_tag_that_does_not_fit_is_refused() {
        assert_eq!(
            read(&[0x11, 0x42, 0, 0, 0, 0]),
            Err(Error::Code { found: 0x42 })
        );
        assert_eq!(
            read(&[0x11, 0x09, 0, 0, 0, 6, 0x01, 0x01, 0, 4, 0xaa, 0xbb]),
            Err(Error::Tag {
                kind: 0x0101,
                said: 4,
                left: 2
            })
        );
        assert_eq!(
            read(&[0x11, 0x09, 0, 0, 0, 3, 0x01, 0x01, 0]),
            Err(Error::Trailing { left: 3 })
        );
        assert_eq!(
            read(&[0x21, 0x09, 0, 0, 0, 0]),
            Err(Error::Header(header::Error::Version { found: 0x21 }))
        );
        for (error, said) in [
            (
                Error::Code { found: 0x42 },
                "a PPPoE discovery packet of code 0x42, which none has",
            ),
            (
                Error::Tag {
                    kind: 0x0101,
                    said: 4,
                    left: 2,
                },
                "a PPPoE tag of kind 0x0101 says 4 bytes, and 2 are left",
            ),
            (
                Error::Trailing { left: 3 },
                "a PPPoE discovery packet ends in 3 bytes that are no tag",
            ),
            (
                Error::Header(header::Error::Short { length: 1 }),
                "a PPPoE packet of 1 bytes is shorter than its header of 6",
            ),
        ] {
            assert_eq!(error.to_string(), said);
        }
    }

    /// Verifies: REQ-NET-109. Technique: boundary. Oracle: specification.
    /// A discovery packet is read up to the length of the Ethernet frame
    /// it travels in, and refused beyond it: a packet of 1500 bytes, its
    /// header included, and one of 1501 (RFC 2516 section 7: Ethernet's
    /// maximum payload of 1500 octets; RFC 4638 section 5.1 raises the
    /// PPP payload a session negotiates, never a discovery packet's).
    #[test]
    fn a_discovery_packet_as_long_as_an_ethernet_frame_carries_is_read_and_one_byte_more_is_refused()
     {
        let value = vec![b's'; header::LONGEST - header::LENGTH - 4 + 1];
        let longest = &value[..value.len() - 1];
        let written = write(
            Code::Request,
            0,
            &[Tag {
                kind: tag::SERVICE_NAME,
                value: longest,
            }],
        );
        assert_eq!(written.len(), header::LONGEST);
        assert_eq!(
            read(&written).map(|packet| packet.tag(tag::SERVICE_NAME)),
            Ok(Some(longest))
        );
        let longer = write(
            Code::Request,
            0,
            &[Tag {
                kind: tag::SERVICE_NAME,
                value: &value,
            }],
        );
        assert_eq!(read(&longer), Err(Error::Long { length: 1501 }));
        assert_eq!(
            Error::Long { length: 1501 }.to_string(),
            "a PPPoE discovery packet of 1501 bytes, where an Ethernet frame carries 1500"
        );
    }

    #[test]
    fn an_end_of_list_ends_what_is_read_and_the_first_tag_of_a_kind_is_its_value() {
        let packet = read(&[
            0x11, 0x07, 0, 0, 0, 16, 0x01, 0x02, 0, 1, b'a', 0x01, 0x02, 0, 1, b'b', 0, 0, 0, 0,
            0xff, 0xff,
        ])
        .expect("an offer");
        assert_eq!(
            packet,
            Packet {
                code: Code::Offer,
                session: 0,
                tags: vec![
                    Tag {
                        kind: tag::AC_NAME,
                        value: b"a"
                    },
                    Tag {
                        kind: tag::AC_NAME,
                        value: b"b"
                    },
                ],
            }
        );
        assert_eq!(packet.tag(tag::AC_NAME), Some(&b"a"[..]));
        assert_eq!(packet.tag(tag::HOST_UNIQ), None);
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// What is written is read back as it was written, and whatever
        /// arrives is read or refused, never a panic.
        #[test]
        fn a_packet_written_is_read_back(
            code in select(CODES.to_vec()),
            session in word::ANY,
            written in vec((1..=u16::MAX, vec(byte::ANY, 0..40)), 0..8),
            noise in vec(byte::ANY, 0..80),
        ) {
            let tags: Vec<Tag<'_>> = written
                .iter()
                .map(|(kind, value)| Tag { kind: *kind, value })
                .collect();
            let packet = write(code, session, &tags);
            proptest::prop_assert_eq!(read(&packet), Ok(Packet { code, session, tags }));
            let _ = read(&noise);
        }
    }
}
