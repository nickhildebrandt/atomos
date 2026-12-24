// SPDX-License-Identifier: Apache-2.0

//! LCP's configuration options as a PPPoE link negotiates them, named once
//! for both ends (RFC 1661 section 6, RFC 2516 section 7): their types,
//! and the bounds of the Maximum-Receive-Unit either end asks for.

/// Maximum-Receive-Unit (RFC 1661 section 6.1).
pub const MRU: u8 = 1;

/// Authentication-Protocol (RFC 1661 section 6.2): its value names the
/// [`super::Method`].
pub const AUTHENTICATION: u8 = 3;

/// Magic-Number (RFC 1661 section 6.4).
pub const MAGIC: u8 = 5;

/// PPP's MRU where none was negotiated (RFC 1661 section 6.1).
pub const DEFAULT_MRU: u16 = 1500;

/// The MRU over PPPoE without RFC 4638: an Ethernet payload of 1500 less
/// the PPPoE header and PPP's protocol field (RFC 2516 section 7) -- and so
/// what every peer of a session must receive, whatever smaller MRU it asked
/// for (RFC 1661 section 6.1).
pub const PPPOE_MRU: u16 = 1492;

/// The least MRU a peer may ask to be sent: the datagram every IPv4 host
/// must accept (RFC 791, RFC 1122 section 3.3.3), below which the session
/// would be no use.
pub const LEAST_MRU: u16 = 576;

/// The MRU nearest `asked` that a link of `most` takes: no less than
/// [`LEAST_MRU`] and no more than `most` -- `most` itself, where the line
/// carries less than [`LEAST_MRU`]. What either end acknowledges where it
/// is `asked`, Naks to otherwise, and takes from a Nak.
#[must_use]
pub fn fitting(asked: u16, most: u16) -> u16 {
    asked.max(LEAST_MRU).min(most)
}

#[cfg(test)]
mod tests {
    use super::{DEFAULT_MRU, LEAST_MRU, PPPOE_MRU, fitting};

    /// Verifies: REQ-PPPOE-2. Technique: boundary. Oracle: specification.
    /// An MRU fits between the least an IPv4 host takes and what the line
    /// carries: each bound, the value beyond it on either side, and a line
    /// that carries less than the least, which wins without a panic.
    #[test]
    fn an_mru_fits_between_the_least_a_host_takes_and_what_the_line_carries() {
        for (asked, most, fitted) in [
            (LEAST_MRU - 1, PPPOE_MRU, LEAST_MRU),
            (LEAST_MRU, PPPOE_MRU, LEAST_MRU),
            (PPPOE_MRU, PPPOE_MRU, PPPOE_MRU),
            (PPPOE_MRU + 1, PPPOE_MRU, PPPOE_MRU),
            (DEFAULT_MRU, DEFAULT_MRU, DEFAULT_MRU),
            (0, 500, 500),
            (500, 500, 500),
            (u16::MAX, 500, 500),
        ] {
            assert_eq!(fitting(asked, most), fitted, "{asked} on {most}");
        }
    }
}
