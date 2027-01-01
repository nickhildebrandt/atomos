// SPDX-License-Identifier: Apache-2.0

//! PPP's packets as a PPPoE session carries them (RFC 1661 section 2, RFC
//! 2516 section 7): a two-byte protocol field -- never compressed, as RFC
//! 2516 forbids it -- and the information after it, read and written; and,
//! a module each, the control packets of LCP and the network control
//! protocols and their options, the types of LCP's and IPCP's options,
//! PAP's and CHAP's.

pub mod chap;
pub mod control;
pub mod ipcp;
pub mod lcp;
pub mod options;
pub mod pap;

/// A PPP protocol's number (RFC 1661 section 2): the least significant bit
/// of its most significant byte nought, of its least significant byte one
/// -- as the ISO 3309 extension of an address field has it, which keeps
/// every number two bytes long. A protocol field that breaks the rule
/// names no protocol, and [`read`] refuses it; RFC 1661 has such a frame
/// treated as one of an unrecognised protocol, which the receiver's LCP
/// Protocol-Rejects once it is open (section 5.7).
///
/// ```
/// use atomos_pppoe::ppp::{Protocol, protocol};
///
/// assert_eq!(Protocol::new(0xc021), Some(protocol::LCP));
/// assert_eq!(Protocol::new(0xc022), None);
/// assert_eq!(Protocol::fixed::<0x0021>().number(), 0x0021);
/// ```
///
/// The compiler refuses a fixed number no protocol can have:
///
/// ```compile_fail
/// let _ = atomos_pppoe::ppp::Protocol::fixed::<0x0121>();
/// ```
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Protocol(u16);

impl Protocol {
    /// The protocol `number` is, where it can be one.
    #[must_use]
    pub const fn new(number: u16) -> Option<Self> {
        if number & 0x0101 == 0x0001 {
            Some(Self(number))
        } else {
            None
        }
    }

    /// The protocol `NUMBER` is: the compiler refuses a number that breaks
    /// RFC 1661's rule.
    #[must_use]
    pub const fn fixed<const NUMBER: u16>() -> Self {
        const {
            assert!(
                NUMBER & 0x0101 == 0x0001,
                "a PPP protocol's number is odd, its first byte even"
            );
        }
        Self(NUMBER)
    }

    /// Its number, as the protocol field carries it.
    #[must_use]
    pub const fn number(self) -> u16 {
        self.0
    }
}

/// Its number, in hexadecimal as the IANA's registry writes it.
impl std::fmt::Debug for Protocol {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "Protocol({:#06x})", self.0)
    }
}

/// The protocols a PPPoE session speaks or is offered (the IANA's "PPP DLL
/// Protocol Numbers").
pub mod protocol {
    use super::Protocol;

    /// IPv4's datagrams (RFC 1332).
    pub const IPV4: Protocol = Protocol::fixed::<0x0021>();
    /// IPv6's datagrams (RFC 5072).
    pub const IPV6: Protocol = Protocol::fixed::<0x0057>();
    /// The IP Control Protocol (RFC 1332).
    pub const IPCP: Protocol = Protocol::fixed::<0x8021>();
    /// The IPv6 Control Protocol (RFC 5072).
    pub const IPV6CP: Protocol = Protocol::fixed::<0x8057>();
    /// The Compression Control Protocol (RFC 1962), which a session refuses.
    pub const CCP: Protocol = Protocol::fixed::<0x80fd>();
    /// The Link Control Protocol (RFC 1661).
    pub const LCP: Protocol = Protocol::fixed::<0xc021>();
    /// The Password Authentication Protocol (RFC 1334, still its one definition).
    pub const PAP: Protocol = Protocol::fixed::<0xc023>();
    /// The Challenge Handshake Authentication Protocol (RFC 1994).
    pub const CHAP: Protocol = Protocol::fixed::<0xc223>();
    /// The Extensible Authentication Protocol (RFC 3748), never spoken.
    pub const EAP: Protocol = Protocol::fixed::<0xc227>();
}

/// The length of the protocol field: two bytes, never compressed (RFC 2516
/// section 7).
const FIELD: usize = 2;

/// The most bytes a PPP packet a PPPoE session carries is: what the PPPoE
/// header's length field says at the most (RFC 2516 section 4).
const LONGEST: usize = 65_535;

/// A PPP packet, read: its protocol and what follows the protocol field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Packet<'a> {
    /// The protocol.
    pub protocol: Protocol,
    /// The protocol's packet.
    pub information: &'a [u8],
}

atomos_error::error! {
    /// A PPP packet that cannot be read.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Error {
        /// Shorter than its protocol field.
        #[error("a PPP packet of {length} bytes is shorter than its protocol field")]
        Short {
            /// How long it was.
            length: usize,
        },
        /// A protocol number no protocol can have: every one is odd, and the
        /// lowest bit of its first byte nought (RFC 1661 section 2).
        #[error("a PPP packet of protocol {found:#06x}, which no protocol can be")]
        Protocol {
            /// The number found.
            found: u16,
        },
    }
}

atomos_error::error! {
    /// A slice handed to a writer of the codec whose length is not one the
    /// packet it is to hold can have: a packet is written into a slice of its
    /// own length, which the writer's `length` says.
    #[error("a slice of {length} bytes, where the packet written into it is {least} to {most}")]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Unfitting {
        /// How long the slice was.
        pub length: usize,
        /// The fewest bytes the packet can be.
        pub least: usize,
        /// The most bytes the packet can be.
        pub most: usize,
    }
}

/// The PPP packet `ppp` is.
///
/// # Errors
///
/// [`Error`], for a packet shorter than its protocol field or a protocol
/// number no protocol can have.
pub fn read(ppp: &[u8]) -> Result<Packet<'_>, Error> {
    let (protocol, information) = ppp
        .split_first_chunk::<FIELD>()
        .ok_or(Error::Short { length: ppp.len() })?;
    let found = u16::from_be_bytes(*protocol);
    let protocol = Protocol::new(found).ok_or(Error::Protocol { found })?;
    Ok(Packet {
        protocol,
        information,
    })
}

/// How long the PPP packet is whose information is `information` bytes
/// long.
#[must_use]
pub const fn length(information: usize) -> usize {
    information.saturating_add(FIELD)
}

/// The PPP packet of `protocol`, written into `packet`, which is as long
/// as the whole packet ([`length`]): its protocol field written, and what
/// follows it handed back for the information.
///
/// # Errors
///
/// [`Unfitting`], for a slice shorter than the protocol field or longer
/// than a PPPoE session carries.
pub fn write_into(protocol: Protocol, packet: &mut [u8]) -> Result<&mut [u8], Unfitting> {
    let length = packet.len();
    let unfitting = Unfitting {
        length,
        least: FIELD,
        most: LONGEST,
    };
    if length > LONGEST {
        return Err(unfitting);
    }
    let (field, information) = packet.split_first_chunk_mut::<FIELD>().ok_or(unfitting)?;
    *field = written(protocol);
    Ok(information)
}

/// The protocol field of `protocol`: the one writer of it, for a packet
/// written whole or in place.
const fn written(protocol: Protocol) -> [u8; FIELD] {
    protocol.0.to_be_bytes()
}

/// The PPP packet of `protocol` that carries `information`: a packet
/// without a secret, its protocol field as the slice form writes it. Its
/// length is not checked here: the PPPoE header that carries it says
/// whether it fits ([`crate::session::header`]).
#[must_use]
pub fn write(protocol: Protocol, information: &[u8]) -> Vec<u8> {
    [&written(protocol)[..], information].concat()
}

/// How a peer is to prove who it is, as LCP's Authentication-Protocol
/// option names it (RFC 1661 section 6.2, RFC 1994 section 3, RFC 2433
/// section 2, RFC 2759 section 2, RFC 3748 section 7.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Method {
    /// PAP: the password itself (RFC 1334).
    Pap,
    /// CHAP with MD5 (RFC 1994).
    ChapMd5,
    /// Microsoft's first CHAP (RFC 2433).
    MsChapV1,
    /// Microsoft's second CHAP (RFC 2759).
    MsChapV2,
    /// CHAP with an algorithm no RFC names.
    Chap(u8),
    /// EAP (RFC 3748), whatever method it would carry.
    Eap,
    /// Another protocol: the number the option names and, where it is
    /// CHAP's, nothing else. It is the number as the peer wrote it, which
    /// may be one no protocol has: the option is one LCP knows, and a value
    /// it cannot take is Naked to another, never Rejected (RFC 1661
    /// sections 5.3 and 6.2).
    Other(u16),
}

impl Method {
    /// The method an Authentication-Protocol option's `value` names, or
    /// `None` for a value no method has: shorter than a protocol, or longer
    /// than CHAP's algorithm.
    #[must_use]
    pub fn of(value: &[u8]) -> Option<Self> {
        let (number, algorithm) = match *value {
            [high, low] => (u16::from_be_bytes([high, low]), None),
            [high, low, algorithm] => (u16::from_be_bytes([high, low]), Some(algorithm)),
            _ => return None,
        };
        Some(match (Protocol::new(number), algorithm) {
            (Some(protocol::PAP), None) => Self::Pap,
            (Some(protocol::EAP), None) => Self::Eap,
            (Some(protocol::CHAP), Some(0x05)) => Self::ChapMd5,
            (Some(protocol::CHAP), Some(0x80)) => Self::MsChapV1,
            (Some(protocol::CHAP), Some(0x81)) => Self::MsChapV2,
            (Some(protocol::CHAP), Some(other)) => Self::Chap(other),
            _ => Self::Other(number),
        })
    }

    /// The option's value that names it.
    #[must_use]
    pub fn value(self) -> options::Value<Vec<u8>> {
        let [high, low] = protocol::CHAP.number().to_be_bytes();
        let chap = |algorithm| options::Value::fixed(&[high, low, algorithm]).to_vec();
        let named = |number: u16| options::Value::fixed(&number.to_be_bytes()).to_vec();
        match self {
            Self::Pap => named(protocol::PAP.number()),
            Self::Eap => named(protocol::EAP.number()),
            Self::Other(other) => named(other),
            Self::ChapMd5 => chap(0x05),
            Self::MsChapV1 => chap(0x80),
            Self::MsChapV2 => chap(0x81),
            Self::Chap(algorithm) => chap(algorithm),
        }
    }
}

/// As the RFCs and providers name it.
impl std::fmt::Display for Method {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Pap => formatter.write_str("PAP"),
            Self::ChapMd5 => formatter.write_str("CHAP with MD5"),
            Self::MsChapV1 => formatter.write_str("MS-CHAPv1"),
            Self::MsChapV2 => formatter.write_str("MS-CHAPv2"),
            Self::Chap(algorithm) => write!(formatter, "CHAP with algorithm {algorithm:#04x}"),
            Self::Eap => formatter.write_str("EAP"),
            Self::Other(protocol) => write!(formatter, "the protocol {protocol:#06x}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use proptest::collection::vec;
    use proptest::num::u8 as byte;

    use super::{
        Error, Method, Packet, Protocol, Unfitting, length, protocol, read, write, write_into,
    };

    /// Verifies: REQ-NET-109. Technique: partition. Oracle: specification.
    /// A protocol's number is odd and its first byte even, so that the
    /// field is two bytes long: each of the four combinations of the two
    /// bits (RFC 1661 section 2).
    #[test]
    fn a_protocol_is_a_number_whose_last_byte_is_odd_and_whose_first_is_even() {
        assert_eq!(Protocol::new(0xc021), Some(protocol::LCP));
        assert_eq!(protocol::LCP.number(), 0xc021);
        for broken in [0xc020, 0xc121, 0xc120] {
            assert_eq!(Protocol::new(broken), None, "{broken:#06x}");
        }
        assert_eq!(format!("{:?}", protocol::IPV4), "Protocol(0x0021)");
        assert_eq!(
            Protocol::fixed::<0x8281>(),
            Protocol::new(0x8281).expect("odd, its first byte even")
        );
    }

    /// Verifies: REQ-NET-109. Technique: boundary. Oracle: specification.
    /// A PPP packet is written into a slice of its own length, its protocol
    /// field first, the rest left for the information: slices of 1, 2,
    /// 65535 and 65536 bytes (RFC 1661 section 2; RFC 2516 section 4, whose
    /// length field bounds what a session carries).
    #[test]
    fn a_packet_is_written_into_a_slice_of_its_length_and_no_other() {
        let mut packet = vec![0; length(3)];
        let information = write_into(protocol::PAP, &mut packet).expect("its length");
        information.copy_from_slice(&[1, 2, 3]);
        assert_eq!(packet, write(protocol::PAP, &[1, 2, 3]));
        let mut field = [0; 2];
        assert_eq!(write_into(protocol::LCP, &mut field), Ok(&mut [][..]));
        assert_eq!(field, [0xc0, 0x21]);
        let mut longest = vec![0; 65_535];
        assert!(write_into(protocol::IPV4, &mut longest).is_ok());
        for wrong in [1, 65_536] {
            assert_eq!(
                write_into(protocol::LCP, &mut vec![0; wrong]),
                Err(Unfitting {
                    length: wrong,
                    least: 2,
                    most: 65_535
                })
            );
        }
        assert_eq!(
            Unfitting {
                length: 1,
                least: 2,
                most: 65_535
            }
            .to_string(),
            "a slice of 1 bytes, where the packet written into it is 2 to 65535"
        );
    }

    #[test]
    fn a_packet_too_short_or_of_an_impossible_protocol_is_refused() {
        assert_eq!(read(&[0xc0]), Err(Error::Short { length: 1 }));
        // Even, and the first byte's lowest bit set: neither is a protocol.
        assert_eq!(
            read(&[0xc0, 0x22, 1]),
            Err(Error::Protocol { found: 0xc022 })
        );
        assert_eq!(
            read(&[0xc1, 0x21, 1]),
            Err(Error::Protocol { found: 0xc121 })
        );
        assert_eq!(
            Error::Short { length: 1 }.to_string(),
            "a PPP packet of 1 bytes is shorter than its protocol field"
        );
        assert_eq!(
            Error::Protocol { found: 0xc022 }.to_string(),
            "a PPP packet of protocol 0xc022, which no protocol can be"
        );
        assert_eq!(
            read(&[0xc0, 0x21]),
            Ok(Packet {
                protocol: protocol::LCP,
                information: b""
            })
        );
    }

    #[test]
    fn every_method_is_read_from_the_value_that_names_it_and_said() {
        for (method, value, said) in [
            (Method::Pap, &[0xc0, 0x23][..], "PAP"),
            (Method::ChapMd5, &[0xc2, 0x23, 0x05], "CHAP with MD5"),
            (Method::MsChapV1, &[0xc2, 0x23, 0x80], "MS-CHAPv1"),
            (Method::MsChapV2, &[0xc2, 0x23, 0x81], "MS-CHAPv2"),
            (
                Method::Chap(0x06),
                &[0xc2, 0x23, 0x06],
                "CHAP with algorithm 0x06",
            ),
            (Method::Eap, &[0xc2, 0x27], "EAP"),
            (Method::Other(0xc025), &[0xc0, 0x25], "the protocol 0xc025"),
        ] {
            assert_eq!(Method::of(value), Some(method), "{said}");
            assert_eq!(method.value().bytes(), value, "{said}");
            assert_eq!(method.to_string(), said);
        }
        // A third byte after another protocol than CHAP's is that protocol.
        assert_eq!(Method::of(&[0xc0, 0x23, 7]), Some(Method::Other(0xc023)));
        assert_eq!(Method::of(&[0xc0]), None);
        assert_eq!(Method::of(&[0xc2, 0x23, 5, 0]), None);
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// What is written is read back, and whatever arrives is read or
        /// refused, never a panic.
        #[test]
        fn a_packet_written_is_read_back(
            high in 0..=u8::MAX,
            low in 0..=u8::MAX,
            information in vec(byte::ANY, 0..100),
        ) {
            let protocol = Protocol::new(u16::from_be_bytes([high & 0xfe, low | 1]))
                .expect("odd, its first byte even");
            let written = write(protocol, &information);
            proptest::prop_assert_eq!(
                read(&written),
                Ok(Packet { protocol, information: &information })
            );
            let _ = read(&information);
            let _ = Method::of(&information);
        }
    }
}
