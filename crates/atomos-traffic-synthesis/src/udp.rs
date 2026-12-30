// SPDX-License-Identifier: Apache-2.0

//! A UDP datagram (RFC 768) one end of a flow sends: its ports the
//! flow's, its checksum sealed over the pseudo-header of its family.

use atomos_packet::{protocol, udp};

use crate::capture::Capture;
use crate::flow::{Endpoints, Side};

/// The UDP datagram of `data` that `from` sends -- its header and data,
/// what an IP packet or its fragments carry.
#[must_use]
pub fn datagram(endpoints: &Endpoints, from: Side, data: &[u8]) -> Vec<u8> {
    let (source_port, destination_port) = endpoints.ports(from);
    let length = udp::HEADER + data.len();
    udp::Header {
        source_port,
        destination_port,
        // Longer than sixteen bits says: cut, as a forged one would be.
        length: u16::try_from(length).unwrap_or(u16::MAX),
        checksum: 0,
    }
    .sealed(endpoints.pseudo_header(from, protocol::UDP, length), data)
    .write(data)
}

/// The datagram of `data` that `from` sends, in one packet, pushed into
/// `capture`.
pub fn send(capture: &mut Capture, endpoints: &Endpoints, from: Side, data: &[u8]) {
    let datagram = datagram(endpoints, from, data);
    capture.push(endpoints.frame(from, protocol::UDP, &datagram));
}

#[cfg(test)]
mod tests {
    //! A datagram read back.

    use std::net::Ipv6Addr;

    use atomos_packet::frame::{self, Network, Transport};
    use atomos_packet::protocol;

    use super::send;
    use crate::capture::Capture;
    use crate::flow::{Addresses, Endpoints, Side};

    /// Verifies: REQ-IDS-34. Technique: example. Oracle: specification
    /// (RFC 768: the ports, the length of header and data, the checksum
    /// over IPv6's pseudo-header, RFC 8200 section 8.1).
    #[test]
    fn a_datagram_carries_its_data_between_the_flow_s_ports() {
        let endpoints = Endpoints::new(
            Addresses::V6 {
                client: Ipv6Addr::LOCALHOST,
                server: Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1),
            },
            5_353,
            53,
        );
        let mut capture = Capture::new();
        send(&mut capture, &endpoints, Side::Server, b"answer");
        let walked = frame::walk(&capture.frames()[0].bytes).expect("a frame");
        let Network::Ipv6(_, Transport::Udp(datagram)) = walked.network else {
            panic!("no UDP in IPv6: {walked:?}");
        };
        assert_eq!(
            (
                datagram.header.source_port,
                datagram.header.destination_port
            ),
            (53, 5_353)
        );
        assert_eq!(datagram.header.length, 14);
        assert!(datagram.checksum_holds(endpoints.pseudo_header(Side::Server, protocol::UDP, 14)));
        assert_eq!(datagram.data, b"answer");
    }
}
