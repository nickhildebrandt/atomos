// SPDX-License-Identifier: Apache-2.0

//! A flow's two ends, and what one of them sends put into IP and Ethernet:
//! one packet ([`Endpoints::frame`]), or cut into fragments
//! ([`Endpoints::fragments`]) as RFC 791 section 3.2 and RFC 8200 section
//! 4.5 cut a datagram -- or as an evasion cuts it, the pieces' offsets and
//! bytes as given, overlapping where a case asks.
//!
//! Every header is written by `atomos-packet`'s writers, every checksum
//! sealed there: an IPv4 packet that is not a fragment is atomic (RFC 6864:
//! not to be fragmented, its identification nought), an IPv6 packet carries
//! the extension headers its endpoints name before its transport, a
//! fragment carries them before its fragment header, as the unfragmentable
//! part (RFC 8200 section 4.5).

use std::net::{Ipv4Addr, Ipv6Addr};

use atomos_packet::checksum::{Sum, ipv4_pseudo_header, ipv6_pseudo_header};
use atomos_packet::{ethernet, ipv4, ipv6};

/// The client's Ethernet address: locally administered, individual.
pub const CLIENT_HARDWARE: ethernet::Address = [0x02, 0, 0, 0, 0, 0x01];

/// The server's Ethernet address: locally administered, individual.
pub const SERVER_HARDWARE: ethernet::Address = [0x02, 0, 0, 0, 0, 0x02];

/// IPv6's hop limit on every packet, as IPv4's time to live is
/// [`ipv4::TIME_TO_LIVE`].
pub const HOP_LIMIT: u8 = 64;

/// The end of a flow that sends.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Side {
    /// The end that opened it: the rule language's `to_server` is what it
    /// sends.
    Client,
    /// The end it was opened to: `to_client` is what it sends.
    Server,
}

impl Side {
    /// The other end.
    #[must_use]
    pub const fn other(self) -> Self {
        match self {
            Self::Client => Self::Server,
            Self::Server => Self::Client,
        }
    }

    /// Its place in a pair kept for both ends: the client's first.
    #[must_use]
    pub const fn index(self) -> usize {
        match self {
            Self::Client => 0,
            Self::Server => 1,
        }
    }
}

/// The two ends' addresses, of one family.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Addresses {
    /// IPv4's.
    V4 {
        /// The client's.
        client: Ipv4Addr,
        /// The server's.
        server: Ipv4Addr,
    },
    /// IPv6's.
    V6 {
        /// The client's.
        client: Ipv6Addr,
        /// The server's.
        server: Ipv6Addr,
    },
}

/// An IPv6 extension header every packet of a flow carries before its
/// transport, or before its fragment header (RFC 8200 section 4.1's
/// order is the caller's: they are written as listed).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Extension {
    /// A hop-by-hop options header holding these options.
    HopByHop(Vec<u8>),
    /// A routing header: its type, segments left and data after them.
    Routing(Vec<u8>),
    /// A destination options header holding these options.
    DestinationOptions(Vec<u8>),
}

impl Extension {
    /// The next header that names it.
    #[must_use]
    pub const fn kind(&self) -> u8 {
        match self {
            Self::HopByHop(_) => ipv6::HOP_BY_HOP,
            Self::Routing(_) => ipv6::ROUTING,
            Self::DestinationOptions(_) => ipv6::DESTINATION_OPTIONS,
        }
    }

    /// Its body: the options or the routing data.
    #[must_use]
    pub fn body(&self) -> &[u8] {
        match self {
            Self::HopByHop(body) | Self::Routing(body) | Self::DestinationOptions(body) => body,
        }
    }
}

/// A piece of a datagram sent as a fragment: where its bytes lie in the
/// datagram's, in words of eight bytes as both IPs count it, its bytes,
/// and whether more fragments follow it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Piece {
    /// Where its bytes lie, in words of eight bytes: thirteen bits.
    pub offset: u16,
    /// Its bytes.
    pub bytes: Vec<u8>,
    /// Whether more fragments follow it (`MF`, `M`).
    pub more: bool,
}

/// A flow's two ends: their addresses, their ports and the extension
/// headers an IPv6 packet of it carries.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Endpoints {
    /// The two addresses.
    pub addresses: Addresses,
    /// The client's port.
    pub client_port: u16,
    /// The server's port.
    pub server_port: u16,
    /// What each IPv6 packet carries before its transport; none for IPv4.
    pub extensions: Vec<Extension>,
}

impl Endpoints {
    /// The ends at these addresses and ports, with no extension header.
    #[must_use]
    pub const fn new(addresses: Addresses, client_port: u16, server_port: u16) -> Self {
        Self {
            addresses,
            client_port,
            server_port,
            extensions: Vec::new(),
        }
    }

    /// The ports of what `from` sends: its own, then the other's.
    #[must_use]
    pub const fn ports(&self, from: Side) -> (u16, u16) {
        match from {
            Side::Client => (self.client_port, self.server_port),
            Side::Server => (self.server_port, self.client_port),
        }
    }

    /// The sum of the pseudo-header of `length` bytes of `protocol` that
    /// `from` sends (RFC 9293 section 3.1, RFC 8200 section 8.1).
    #[must_use]
    pub fn pseudo_header(&self, from: Side, protocol: u8, length: usize) -> Sum {
        match self.addresses {
            Addresses::V4 { client, server } => {
                let (source, destination) = ordered(from, client, server);
                // A transport longer than a packet's length is no IPv4
                // packet's: its sum is written cut, as the length would be.
                let length = u16::try_from(length).unwrap_or(u16::MAX);
                ipv4_pseudo_header(source, destination, protocol, length)
            }
            Addresses::V6 { client, server } => {
                let (source, destination) = ordered(from, client, server);
                let length = u32::try_from(length).unwrap_or(u32::MAX);
                ipv6_pseudo_header(source, destination, protocol, length)
            }
        }
    }

    /// The frame of `transport`, of `protocol`, that `from` sends in one
    /// packet: Ethernet, then IPv4 atomic or IPv6 with the endpoints'
    /// extension headers.
    #[must_use]
    pub fn frame(&self, from: Side, protocol: u8, transport: &[u8]) -> Vec<u8> {
        match self.addresses {
            Addresses::V4 { client, server } => {
                let (source, destination) = ordered(from, client, server);
                let header = ipv4::Header::new(source, destination, protocol, transport.len())
                    .unwrap_or_else(|_| oversized_ipv4(source, destination, protocol));
                ethernet_of(from, ethernet::IPV4, &header.write(&[], transport))
            }
            Addresses::V6 { client, server } => {
                let (source, destination) = ordered(from, client, server);
                let (first, mut payload) = chained(&self.extensions, protocol);
                payload.extend_from_slice(transport);
                let header = ipv6_header(source, destination, first, payload.len());
                ethernet_of(from, ethernet::IPV6, &header.write(&payload))
            }
        }
    }

    /// The frames of the datagram of `protocol` that `from` sends cut into
    /// `pieces`, each a fragment of the datagram `identification` names --
    /// IPv4's sixteen bits of it, IPv6's thirty-two -- in the order given.
    #[must_use]
    pub fn fragments(
        &self,
        from: Side,
        protocol: u8,
        identification: u32,
        pieces: &[Piece],
    ) -> Vec<Vec<u8>> {
        pieces
            .iter()
            .map(|piece| self.fragment(from, protocol, identification, piece))
            .collect()
    }

    /// The frame of one fragment ([`Endpoints::fragments`]).
    fn fragment(&self, from: Side, protocol: u8, identification: u32, piece: &Piece) -> Vec<u8> {
        let offset = piece.offset & 0x1fff;
        match self.addresses {
            Addresses::V4 { client, server } => {
                let (source, destination) = ordered(from, client, server);
                let total_length =
                    u16::try_from(ipv4::LEAST_HEADER + piece.bytes.len()).unwrap_or(u16::MAX);
                let more = if piece.more { ipv4::MORE_FRAGMENTS } else { 0 };
                let header = ipv4::Header {
                    version: ipv4::VERSION,
                    header_words: 5,
                    type_of_service: 0,
                    total_length,
                    // IPv4's identification is sixteen bits: the low half.
                    identification: u16::try_from(identification & 0xffff).unwrap_or(0),
                    fragment: more | offset,
                    time_to_live: ipv4::TIME_TO_LIVE,
                    protocol,
                    checksum: 0,
                    source,
                    destination,
                }
                .sealed(&[]);
                ethernet_of(from, ethernet::IPV4, &header.write(&[], &piece.bytes))
            }
            Addresses::V6 { client, server } => {
                let (source, destination) = ordered(from, client, server);
                let (first, mut payload) = chained(&self.extensions, ipv6::FRAGMENT);
                payload.extend(
                    ipv6::Fragment {
                        offset,
                        more: piece.more,
                        identification,
                    }
                    .write(protocol),
                );
                payload.extend_from_slice(&piece.bytes);
                let header = ipv6_header(source, destination, first, payload.len());
                ethernet_of(from, ethernet::IPV6, &header.write(&payload))
            }
        }
    }
}

/// The source and destination of what `from` sends, of the client's and
/// the server's addresses.
const fn ordered<A: Copy>(from: Side, client: A, server: A) -> (A, A) {
    match from {
        Side::Client => (client, server),
        Side::Server => (server, client),
    }
}

/// The frame of `payload` of `ethertype` that `from` sends.
fn ethernet_of(from: Side, ethertype: u16, payload: &[u8]) -> Vec<u8> {
    let (source, destination) = ordered(from, CLIENT_HARDWARE, SERVER_HARDWARE);
    ethernet::write(destination, source, ethertype, payload)
}

/// The header of a packet longer than IPv4 says, its length cut to the
/// largest: what a caller that sends more than a packet holds is written,
/// and a reader reads as far as its length says.
fn oversized_ipv4(source: Ipv4Addr, destination: Ipv4Addr, protocol: u8) -> ipv4::Header {
    ipv4::Header {
        version: ipv4::VERSION,
        header_words: 5,
        type_of_service: 0,
        total_length: u16::MAX,
        identification: 0,
        fragment: ipv4::DONT_FRAGMENT,
        time_to_live: ipv4::TIME_TO_LIVE,
        protocol,
        checksum: 0,
        source,
        destination,
    }
    .sealed(&[])
}

/// An IPv6 fixed header naming `next_header`, `payload_length` bytes after
/// it.
fn ipv6_header(
    source: Ipv6Addr,
    destination: Ipv6Addr,
    next_header: u8,
    payload_length: usize,
) -> ipv6::Header {
    ipv6::Header {
        version: ipv6::VERSION,
        traffic_class: 0,
        flow_label: 0,
        // A payload longer than sixteen bits says is a jumbogram's, which
        // no flow here sends: cut as a forged one would be.
        payload_length: u16::try_from(payload_length).unwrap_or(u16::MAX),
        next_header,
        hop_limit: HOP_LIMIT,
        source,
        destination,
    }
}

/// `extensions` written as a chain ending in `last`: the next header that
/// names the first of them (or `last` where there is none), and their
/// bytes.
fn chained(extensions: &[Extension], last: u8) -> (u8, Vec<u8>) {
    let mut bytes = Vec::new();
    for (place, extension) in extensions.iter().enumerate() {
        let next = extensions.get(place + 1).map_or(last, Extension::kind);
        bytes.extend(ipv6::write_extension(
            extension.kind(),
            next,
            extension.body(),
        ));
    }
    let first = extensions.first().map_or(last, Extension::kind);
    (first, bytes)
}

#[cfg(test)]
mod tests {
    //! A flow's packets and fragments, read back by `atomos-packet`.

    use std::net::{Ipv4Addr, Ipv6Addr};

    use atomos_packet::frame::{self, Network, Transport};
    use atomos_packet::{ethernet, ipv4, ipv6, protocol, udp};

    use super::{Addresses, CLIENT_HARDWARE, Endpoints, Extension, Piece, SERVER_HARDWARE, Side};

    fn v4() -> Endpoints {
        Endpoints::new(
            Addresses::V4 {
                client: Ipv4Addr::new(192, 0, 2, 10),
                server: Ipv4Addr::new(198, 51, 100, 20),
            },
            40_000,
            53,
        )
    }

    fn v6() -> Endpoints {
        Endpoints::new(
            Addresses::V6 {
                client: Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 10),
                server: Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 20),
            },
            40_000,
            53,
        )
    }

    /// A UDP datagram of `data` from `from`, sealed.
    fn datagram(endpoints: &Endpoints, from: Side, data: &[u8]) -> Vec<u8> {
        let (source_port, destination_port) = endpoints.ports(from);
        let length = udp::HEADER + data.len();
        udp::Header {
            source_port,
            destination_port,
            length: u16::try_from(length).expect("small"),
            checksum: 0,
        }
        .sealed(endpoints.pseudo_header(from, protocol::UDP, length), data)
        .write(data)
    }

    /// Verifies: REQ-IDS-34. Technique: partition. Oracle: specification
    /// (RFC 791 section 3.1, RFC 6864 section 4.1: an atomic datagram;
    /// RFC 768's checksum over IPv4's pseudo-header; IEEE 802.3's
    /// addresses by the sending side).
    #[test]
    fn an_ipv4_packet_carries_the_transport_each_side_sends() {
        let endpoints = v4();
        for from in [Side::Client, Side::Server] {
            let transport = datagram(&endpoints, from, b"ask");
            let bytes = endpoints.frame(from, protocol::UDP, &transport);
            let walked = frame::walk(&bytes).expect("a frame");
            let (source, destination) = match from {
                Side::Client => (CLIENT_HARDWARE, SERVER_HARDWARE),
                Side::Server => (SERVER_HARDWARE, CLIENT_HARDWARE),
            };
            let read = ethernet::read(&bytes).expect("Ethernet");
            assert_eq!((read.source, read.destination), (source, destination));
            let Network::Ipv4(packet, Transport::Udp(udp)) = walked.network else {
                panic!("no UDP in IPv4: {walked:?}");
            };
            assert!(packet.checksum_holds() && packet.whole());
            assert!(!packet.header.is_fragment());
            assert_eq!(packet.header.fragment, ipv4::DONT_FRAGMENT);
            assert_eq!(
                (udp.header.source_port, udp.header.destination_port),
                endpoints.ports(from)
            );
            assert!(udp.checksum_holds(endpoints.pseudo_header(
                from,
                protocol::UDP,
                transport.len()
            )));
            assert_eq!(udp.data, b"ask");
        }
        assert_eq!(Side::Client.other(), Side::Server);
        assert_eq!(Side::Server.other().index(), 0);
    }

    /// Verifies: REQ-IDS-34. Technique: partition. Oracle: specification
    /// (RFC 8200 section 4: each extension header names the next, the last
    /// the transport; section 8.1's pseudo-header).
    #[test]
    fn an_ipv6_packet_carries_its_extension_headers_before_the_transport() {
        let mut endpoints = v6();
        endpoints.extensions = vec![
            Extension::HopByHop(Vec::new()),
            Extension::Routing(vec![0, 0]),
            Extension::DestinationOptions(vec![0xc2, 2, 1, 2]),
        ];
        let transport = datagram(&endpoints, Side::Client, b"ask");
        let bytes = endpoints.frame(Side::Client, protocol::UDP, &transport);
        let read = ipv6::read(&bytes[ethernet::HEADER..]).expect("IPv6");
        assert!(read.whole());
        assert_eq!(read.header.next_header, ipv6::HOP_BY_HOP);
        let mut rest = read.payload;
        let mut kind = read.header.next_header;
        let mut kinds = Vec::new();
        while ipv6::is_extension(kind) {
            let extension = ipv6::extension(kind, rest).expect("an extension header");
            kinds.push(kind);
            kind = extension.next_header;
            rest = &rest[extension.length()..];
        }
        assert_eq!(
            kinds,
            [ipv6::HOP_BY_HOP, ipv6::ROUTING, ipv6::DESTINATION_OPTIONS]
        );
        assert_eq!(kind, protocol::UDP);
        let udp = udp::read(rest).expect("UDP");
        assert!(udp.checksum_holds(endpoints.pseudo_header(
            Side::Client,
            protocol::UDP,
            transport.len()
        )));
        assert_eq!(udp.data, b"ask");
    }

    /// Verifies: REQ-IDS-34. Technique: partition, boundary. Oracle:
    /// specification (RFC 791 section 3.2: the offset in words of eight,
    /// `MF`, the identification; RFC 8200 section 4.5: the fragment header
    /// after the unfragmentable part).
    #[test]
    fn a_datagram_is_cut_into_fragments_where_the_pieces_say() {
        let pieces = [
            Piece {
                offset: 0,
                bytes: vec![1; 16],
                more: true,
            },
            Piece {
                offset: 2,
                bytes: vec![2; 5],
                more: false,
            },
        ];
        let frames = v4().fragments(Side::Client, protocol::UDP, 0x0001_abcd, &pieces);
        assert_eq!(frames.len(), 2);
        for (frame, piece) in frames.iter().zip(&pieces) {
            let packet = ipv4::read(&frame[ethernet::HEADER..]).expect("IPv4");
            assert!(packet.checksum_holds() && packet.whole());
            assert_eq!(packet.header.identification, 0xabcd);
            assert_eq!(packet.header.offset(), piece.offset);
            assert_eq!(packet.header.more_fragments(), piece.more);
            assert_eq!(packet.payload, piece.bytes);
        }
        let mut endpoints = v6();
        endpoints.extensions = vec![Extension::HopByHop(Vec::new())];
        let frames = endpoints.fragments(Side::Server, protocol::UDP, 0x0001_abcd, &pieces);
        for (frame, piece) in frames.iter().zip(&pieces) {
            let packet = ipv6::read(&frame[ethernet::HEADER..]).expect("IPv6");
            assert!(packet.whole());
            let hop = ipv6::extension(packet.header.next_header, packet.payload).expect("hop");
            assert_eq!(hop.next_header, ipv6::FRAGMENT);
            let fragment =
                ipv6::extension(ipv6::FRAGMENT, &packet.payload[hop.length()..]).expect("fragment");
            assert_eq!(fragment.next_header, protocol::UDP);
            let fields = fragment.fragment().expect("fields");
            assert_eq!(
                (fields.offset, fields.more, fields.identification),
                (piece.offset, piece.more, 0x0001_abcd)
            );
            assert_eq!(&packet.payload[hop.length() + 8..], piece.bytes);
        }
    }

    /// Verifies: REQ-IDS-34. Technique: boundary. Oracle: specification
    /// (RFC 791: a total length of sixteen bits; a longer transport is
    /// written with the length cut, never refused, as a forging writer
    /// writes it).
    #[test]
    fn a_transport_longer_than_an_ipv4_packet_is_written_with_its_length_cut() {
        let endpoints = v4();
        let transport = vec![0; 70_000];
        let bytes = endpoints.frame(Side::Client, protocol::UDP, &transport);
        let packet = ipv4::read(&bytes[ethernet::HEADER..]).expect("IPv4");
        assert_eq!(packet.header.total_length, u16::MAX);
        assert!(packet.checksum_holds());
    }
}
