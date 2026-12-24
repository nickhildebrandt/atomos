// SPDX-License-Identifier: Apache-2.0

//! PPP's packets as a PPPoE session carries them (RFC 1661 section 2, RFC
//! 2516 section 7): a two-byte protocol field -- never compressed, as RFC
//! 2516 forbids it -- and the information after it, read and written; and,
//! a module each, the control packets of LCP and the network control
//! protocols and their options, PAP's and CHAP's.

pub mod chap;
pub mod control;
pub mod options;
pub mod pap;

/// The MRU over PPPoE without RFC 4638: an Ethernet payload of 1500 less
/// the PPPoE header and PPP's protocol field (RFC 2516 section 7) -- and so
/// what every peer of a session must receive, whatever smaller MRU it asked
/// for (RFC 1661 section 6.1).
pub const PPPOE_MRU: u16 = 1492;

/// The protocols a PPPoE session speaks or is offered (the IANA's "PPP DLL
/// Protocol Numbers").
pub mod protocol {
    /// IPv4's datagrams (RFC 1332).
    pub const IPV4: u16 = 0x0021;
    /// IPv6's datagrams (RFC 5072).
    pub const IPV6: u16 = 0x0057;
    /// The IP Control Protocol (RFC 1332).
    pub const IPCP: u16 = 0x8021;
    /// The IPv6 Control Protocol (RFC 5072).
    pub const IPV6CP: u16 = 0x8057;
    /// The Compression Control Protocol (RFC 1962), which a session refuses.
    pub const CCP: u16 = 0x80fd;
    /// The Link Control Protocol (RFC 1661).
    pub const LCP: u16 = 0xc021;
    /// The Password Authentication Protocol (RFC 1334).
    pub const PAP: u16 = 0xc023;
    /// The Challenge Handshake Authentication Protocol (RFC 1994).
    pub const CHAP: u16 = 0xc223;
    /// The Extensible Authentication Protocol (RFC 3748), never spoken.
    pub const EAP: u16 = 0xc227;
}

/// A PPP packet, read: its protocol and what follows the protocol field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Packet<'a> {
    /// The protocol ([`protocol`]).
    pub protocol: u16,
    /// The protocol's packet.
    pub information: &'a [u8],
}

/// A PPP packet that cannot be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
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

/// The PPP packet `ppp` is.
///
/// # Errors
///
/// [`Error`], for a packet shorter than its protocol field or a protocol
/// number no protocol can have.
pub fn read(ppp: &[u8]) -> Result<Packet<'_>, Error> {
    let (protocol, information) = ppp
        .split_first_chunk::<2>()
        .ok_or(Error::Short { length: ppp.len() })?;
    let protocol = u16::from_be_bytes(*protocol);
    if protocol & 0x0101 != 0x0001 {
        return Err(Error::Protocol { found: protocol });
    }
    Ok(Packet {
        protocol,
        information,
    })
}

/// The PPP packet of `protocol` that carries `information`.
#[must_use]
pub fn write(protocol: u16, information: &[u8]) -> Vec<u8> {
    let mut ppp = Vec::with_capacity(2 + information.len());
    ppp.extend(protocol.to_be_bytes());
    ppp.extend(information);
    ppp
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
    /// Another protocol: the number and, where it is CHAP's, nothing else.
    Other(u16),
}

impl Method {
    /// The method an Authentication-Protocol option's `value` names, or
    /// `None` for a value no method has: shorter than a protocol, or longer
    /// than CHAP's algorithm.
    #[must_use]
    pub fn of(value: &[u8]) -> Option<Self> {
        match *value {
            [high, low] => Some(match u16::from_be_bytes([high, low]) {
                protocol::PAP => Self::Pap,
                protocol::EAP => Self::Eap,
                other => Self::Other(other),
            }),
            [0xc2, 0x23, algorithm] => Some(match algorithm {
                0x05 => Self::ChapMd5,
                0x80 => Self::MsChapV1,
                0x81 => Self::MsChapV2,
                other => Self::Chap(other),
            }),
            [high, low, _] => Some(Self::Other(u16::from_be_bytes([high, low]))),
            _ => None,
        }
    }

    /// The option's value that names it.
    #[must_use]
    pub fn value(self) -> options::Value<Vec<u8>> {
        let [high, low] = protocol::CHAP.to_be_bytes();
        let chap = |algorithm| options::Value::fixed(&[high, low, algorithm]).to_vec();
        match self {
            Self::Pap => options::Value::fixed(&protocol::PAP.to_be_bytes()).to_vec(),
            Self::Eap => options::Value::fixed(&protocol::EAP.to_be_bytes()).to_vec(),
            Self::Other(other) => options::Value::fixed(&other.to_be_bytes()).to_vec(),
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

    use super::{Error, Method, Packet, protocol, read, write};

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
        /// What is written is read back, and whatever arrives is read or
        /// refused, never a panic.
        #[test]
        fn a_packet_written_is_read_back(
            high in 0..=u8::MAX,
            low in 0..=u8::MAX,
            information in vec(byte::ANY, 0..100),
        ) {
            let protocol = u16::from_be_bytes([high & 0xfe, low | 1]);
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
