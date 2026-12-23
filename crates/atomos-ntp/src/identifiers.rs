// SPDX-License-Identifier: Apache-2.0
//
// Follows ntp-proto 1.9.0's src/identifiers.rs by the ntpd-rs contributors
// (Trifecta Tech Foundation, Tweede Golf), under Apache-2.0 OR MIT
// (ATTRIBUTION.md).

//! A packet's reference identifier (RFC 5905 section 7.3): the four bytes
//! that name a server's own source, or, where its stratum is nought, the
//! kiss code it sends in place of the time.

/// The four bytes of a reference identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ReferenceId(u32);

impl ReferenceId {
    /// `DENY`: the server refuses this client for good (RFC 5905 section
    /// 7.4).
    pub const KISS_DENY: Self = Self(u32::from_be_bytes(*b"DENY"));
    /// `RATE`: the client asks too often.
    pub const KISS_RATE: Self = Self(u32::from_be_bytes(*b"RATE"));
    /// `RSTR`: the server restricts access to this client.
    pub const KISS_RSTR: Self = Self(u32::from_be_bytes(*b"RSTR"));
    /// `NTSN`: the server could not open the client's cookie, NTS's
    /// negative acknowledgement (RFC 8915 section 5.7).
    pub const KISS_NTSN: Self = Self(u32::from_be_bytes(*b"NTSN"));
    /// `XNON`: no source at all, as upstream writes it.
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
}

#[cfg(test)]
mod tests {
    use super::ReferenceId;

    #[test]
    fn kiss_codes_are_their_four_ascii_letters() {
        assert_eq!(ReferenceId::KISS_DENY.to_bytes(), *b"DENY");
        assert_eq!(ReferenceId::KISS_RATE.to_bytes(), *b"RATE");
        assert_eq!(ReferenceId::KISS_RSTR.to_bytes(), *b"RSTR");
        assert_eq!(ReferenceId::KISS_NTSN.to_bytes(), *b"NTSN");
        assert_eq!(ReferenceId::NONE.to_bytes(), *b"XNON");
        assert_eq!(ReferenceId::from_bytes(*b"PTB\0").to_bytes(), *b"PTB\0");
    }
}
