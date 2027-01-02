// SPDX-License-Identifier: Apache-2.0

//! Follows `statime-ntp`: `src/identifiers.rs`; changed by atomos as the
//! crate's `ATTRIBUTION.md` says file by file.
//!
//! A packet's reference identifier (RFC 5905 section 7.3): the four bytes
//! that name a server's own source, or, where its stratum is nought, the
//! kiss code it sends in place of the time.

use std::net::IpAddr;

/// The four bytes of a reference identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ReferenceId(u32);

impl ReferenceId {
    /// `DENY`: the server refuses this client for good (RFC 5905 section
    /// 7.4).
    pub(crate) const KISS_DENY: Self = Self(u32::from_be_bytes(*b"DENY"));
    /// `RATE`: the client asks too often.
    pub(crate) const KISS_RATE: Self = Self(u32::from_be_bytes(*b"RATE"));
    /// `RSTR`: the server restricts access to this client.
    pub(crate) const KISS_RSTR: Self = Self(u32::from_be_bytes(*b"RSTR"));
    /// `NTSN`: the server could not open the client's cookie, NTS's
    /// negative acknowledgement (RFC 8915 section 5.7).
    pub(crate) const KISS_NTSN: Self = Self(u32::from_be_bytes(*b"NTSN"));
    /// `INIT`: the server has not synchronised its clock yet (RFC 5905
    /// section 7.4), what a server of atomos's says while it keeps no
    /// time.
    pub const KISS_INIT: Self = Self(u32::from_be_bytes(*b"INIT"));
    /// `XNON`: no source at all -- the system's while it follows none, and
    /// a source's before its server has answered, both at stratum 16; no
    /// kiss code of RFC 5905 section 7.4.
    pub const NONE: Self = Self(u32::from_be_bytes(*b"XNON"));

    /// The identifier the wire's four bytes say.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 4]) -> Self {
        Self(u32::from_be_bytes(bytes))
    }

    /// The four bytes the wire carries it as.
    #[must_use]
    pub const fn to_bytes(self) -> [u8; 4] {
        self.0.to_be_bytes()
    }

    /// The identifier a server above stratum one names the server it
    /// follows by, at `address` (RFC 5905 section 7.3): an IPv4 address
    /// itself; of an IPv6 address, four bytes of its digest. A client finds
    /// a timing loop by it: an answer naming the address the client asked
    /// from is of a server that follows the client.
    ///
    /// A departure from RFC 5905, stated plainly: for an IPv6 address the
    /// RFC takes the first four bytes of MD5, and atomos takes the first
    /// four of SHA-256, MD5 being computed in atomos for CHAP's response
    /// alone (EX-5). atomos's own servers and clients agree with each
    /// other, so a loop between two atomos machines over IPv6 is found. A
    /// foreign server, computing MD5, cannot recognise a loop through an
    /// atomos server over IPv6, nor atomos one through it. That is harmless
    /// where it arises at all: atomos serves its own networks and follows
    /// operators' servers, never a machine it serves.
    #[must_use]
    pub fn of_address(address: IpAddr) -> Self {
        match address {
            IpAddr::V4(four) => Self::from_bytes(four.octets()),
            IpAddr::V6(six) => {
                let digest = atomos_cryptography::digest::standard(
                    atomos_cryptography::digest::Standard::NtpReferenceIdentifier,
                    &six.octets(),
                );
                Self::from_bytes([digest[0], digest[1], digest[2], digest[3]])
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use super::ReferenceId;

    /// Verifies: REQ-TIME-8, REQ-TIME-146, REQ-TIME-206. Technique: partition. Oracle: specification.
    #[test]
    fn kiss_codes_are_their_four_ascii_letters() {
        assert_eq!(ReferenceId::KISS_DENY.to_bytes(), *b"DENY");
        assert_eq!(ReferenceId::KISS_RATE.to_bytes(), *b"RATE");
        assert_eq!(ReferenceId::KISS_RSTR.to_bytes(), *b"RSTR");
        assert_eq!(ReferenceId::KISS_NTSN.to_bytes(), *b"NTSN");
        assert_eq!(ReferenceId::KISS_INIT.to_bytes(), *b"INIT");
        assert_eq!(ReferenceId::NONE.to_bytes(), *b"XNON");
        assert_eq!(ReferenceId::from_bytes(*b"PTB\0").to_bytes(), *b"PTB\0");
    }

    /// Verifies: REQ-TIME-64. Technique: partition. Oracle: specification.
    #[test]
    fn a_server_followed_is_named_by_its_ipv4_address_or_an_ipv6_address_s_digest() {
        // RFC 5905 section 7.3: 192.0.2.1 is c0000201.
        let four = ReferenceId::of_address(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)));
        assert_eq!(four.to_bytes(), [0xc0, 0, 2, 1]);
        // 2001:db8::1's SHA-256 begins 1e03d7e1, as `sha256sum` of its 16
        // bytes says.
        let six =
            ReferenceId::of_address(IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)));
        assert_eq!(six.to_bytes(), [0x1e, 0x03, 0xd7, 0xe1]);
    }
}
