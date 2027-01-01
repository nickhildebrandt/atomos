// SPDX-License-Identifier: Apache-2.0

//! Ethernet frames the daemon makes to ask the XDP ingress program about,
//! and to flood a network's DHCP server with (decision 0086): IPv4 in an
//! Ethernet II frame, its header's checksum right, and the transport's
//! header after it -- a TCP segment's, a UDP datagram's, and a DHCP
//! client's discovery and request (RFC 2131) whole -- an ARP request, and a
//! server's offer and acknowledgement, and a client's message to one, known
//! when one is seen.

use std::net::Ipv4Addr;

use atomos_dhcp::datagram::{self, Checksum};
use atomos_dhcp::message::{CLIENT_PORT, HardwareAddress, Kind, Message, Op, SERVER_PORT};
use atomos_dhcp::{message, option};
use atomos_packet::arp::{self, Operation, Packet};
use atomos_packet::ethernet::{self, Address, IPV4, Tag};
use atomos_packet::frame::{self, Network, Transport};
use atomos_packet::{ipv4, protocol, tcp, udp};
use atomos_testd::segment;

/// The broadcast hardware address.
pub(crate) const BROADCAST: Address = ethernet::BROADCAST;

/// The hardware address frames are sent to that are for the machine itself.
pub(crate) const MACHINE: Address = [0x52, 0x54, 0x00, 0x00, 0x00, 0x01];

/// IEEE 802.1AB's ethertype: a neighbour's LLDP announcement.
const LLDP: u16 = 0x88cc;

/// LLDP's nearest-bridge group address, which every agent announces to
/// (IEEE 802.1AB, 7.1).
const NEAREST_BRIDGE: Address = [0x01, 0x80, 0xc2, 0x00, 0x00, 0x0e];

/// TCP's flags, as its header's thirteenth byte holds them: FIN, the
/// sender's last.
pub(crate) const FIN: u8 = tcp::FIN;
/// SYN, a connection asked for.
pub(crate) const SYN: u8 = tcp::SYN;
/// ACK, what the other side sent acknowledged.
pub(crate) const ACK: u8 = tcp::ACK;

/// A hardware address of the daemon's making, from any six bytes: unicast,
/// and locally administered (IEEE 802, the second bit of the first byte),
/// so that it is never a vendor's.
#[must_use]
pub(crate) fn made_up(bytes: Address) -> Address {
    let mut address = bytes;
    address[0] = (address[0] & 0xfc) | 0x02;
    address
}

/// An IPv4 packet from `from` to `to` of `protocol`, headed as
/// [`segment::atomic`] heads the daemon's packets: unfragmented, its
/// header's checksum right.
fn ipv4(from: Ipv4Addr, to: Ipv4Addr, protocol: u8, payload: &[u8]) -> Vec<u8> {
    segment::atomic(from, to, protocol, payload.len()).write(&[], payload)
}

/// A TCP segment's header alone, with `flags`, from port 40,000 to 443, its
/// checksum none: what the XDP program reads of it is its flags.
fn tcp(flags: u8) -> Vec<u8> {
    tcp::Header {
        source_port: 40_000,
        destination_port: 443,
        sequence: 1,
        acknowledgement: 0,
        header_words: 5,
        reserved: 0,
        flags,
        window: 0xffff,
        checksum: 0,
        urgent: 0,
    }
    .write(&[], &[])
}

/// A frame of a TCP segment with `flags`, from `from` to `to`, sent to the
/// machine by `source`.
#[must_use]
pub(crate) fn segment(source: Address, (from, to): (Ipv4Addr, Ipv4Addr), flags: u8) -> Vec<u8> {
    ethernet::write(
        MACHINE,
        source,
        IPV4,
        &ipv4(from, to, protocol::TCP, &tcp(flags)),
    )
}

/// A frame of a UDP datagram from `from` to `to`, ports and payload as
/// given, its checksum none -- which IPv4 allows.
fn datagram(
    (destination, source): (Address, Address),
    (from, to): (Ipv4Addr, Ipv4Addr),
    (from_port, to_port): (u16, u16),
    payload: &[u8],
) -> Vec<u8> {
    let header = segment::atomic(from, to, protocol::UDP, udp::HEADER + payload.len());
    let udp = udp::Header {
        source_port: from_port,
        destination_port: to_port,
        // UDP's length is the packet's less its header of no options.
        length: header.total_length - 20,
        checksum: 0,
    }
    .write(payload);
    ethernet::write(destination, source, IPV4, &header.write(&[], &udp))
}

/// A DHCP client's message from `hardware`, with the transaction `xid`,
/// of the message type `kind` and the options `options` after it, asking
/// to be answered by broadcast -- so that the answer reaches the wire
/// whatever address it was for (RFC 2131, 4.1, the broadcast bit): as
/// atomos-dhcp writes it, the codec the machine's own client speaks.
fn client_message(hardware: Address, xid: u32, kind: Kind, options: &[(u8, Ipv4Addr)]) -> Vec<u8> {
    let mut message = Message::new(kind, xid, HardwareAddress(hardware));
    message.broadcast = true;
    for (code, address) in options {
        message.options.insert(*code, address.octets().to_vec());
    }
    message.bytes()
}

/// A DHCP client's discovery from `hardware`, with the transaction `xid`,
/// broadcast from the unspecified address.
#[must_use]
pub(crate) fn discovery(hardware: Address, xid: u32) -> Vec<u8> {
    datagram(
        (BROADCAST, hardware),
        (Ipv4Addr::UNSPECIFIED, Ipv4Addr::BROADCAST),
        (CLIENT_PORT, SERVER_PORT),
        &client_message(hardware, xid, Kind::Discover, &[]),
    )
}

/// A DHCP client's discovery from `hardware` sent from the unspecified
/// address to the server at `server` by unicast, as RFC 2131 (4.4.4) lets
/// a client that knows its server.
#[must_use]
pub(crate) fn unicast_discovery(hardware: Address, xid: u32, server: Ipv4Addr) -> Vec<u8> {
    datagram(
        (MACHINE, hardware),
        (Ipv4Addr::UNSPECIFIED, server),
        (CLIENT_PORT, SERVER_PORT),
        &client_message(hardware, xid, Kind::Discover, &[]),
    )
}

/// A DHCP client's request from `hardware` of the address `offered` by
/// the server `server`, broadcast as a client in SELECTING sends it (RFC
/// 2131, 4.3.2).
#[must_use]
pub(crate) fn request(
    hardware: Address,
    xid: u32,
    (offered, server): (Ipv4Addr, Ipv4Addr),
) -> Vec<u8> {
    datagram(
        (BROADCAST, hardware),
        (Ipv4Addr::UNSPECIFIED, Ipv4Addr::BROADCAST),
        (CLIENT_PORT, SERVER_PORT),
        &client_message(
            hardware,
            xid,
            Kind::Request,
            &[
                (option::REQUESTED_ADDRESS, offered),
                (option::SERVER_IDENTIFIER, server),
            ],
        ),
    )
}

/// A DHCP client's release from `hardware` of the address `leased` it was
/// acknowledged by the server `server`, whose card is `server_hardware`:
/// sent as a client in BOUND sends it (RFC 2131, 4.4.6), by unicast to the
/// server, from the address it gives back, which it names as its own
/// (`ciaddr`), with the server's identifier and nothing it asks for.
#[must_use]
pub(crate) fn release(
    (hardware, server_hardware): (Address, Address),
    xid: u32,
    (leased, server): (Ipv4Addr, Ipv4Addr),
) -> Vec<u8> {
    datagram(
        (server_hardware, hardware),
        (leased, server),
        (CLIENT_PORT, SERVER_PORT),
        &release_message(hardware, xid, (leased, server)),
    )
}

/// The DHCP message of a release from `hardware` of `leased`, to the server
/// `server` ([`release`]): what a client sends in its datagram.
#[must_use]
pub(crate) fn release_message(
    hardware: Address,
    xid: u32,
    (leased, server): (Ipv4Addr, Ipv4Addr),
) -> Vec<u8> {
    let mut message = Message::new(Kind::Release, xid, HardwareAddress(hardware));
    message.client_address = leased;
    message
        .options
        .insert(option::SERVER_IDENTIFIER, server.octets().to_vec());
    message.bytes()
}

/// A DHCP client's discovery from `hardware`, with the transaction `xid`,
/// asking for the address `wanted` (option 50, RFC 2132 9.1): a server
/// offers a free address a client asks for, so the offer says whether it
/// is free -- and, a discovery alone, takes none.
#[must_use]
pub(crate) fn asking_for(hardware: Address, xid: u32, wanted: Ipv4Addr) -> Vec<u8> {
    datagram(
        (BROADCAST, hardware),
        (Ipv4Addr::UNSPECIFIED, Ipv4Addr::BROADCAST),
        (CLIENT_PORT, SERVER_PORT),
        &client_message(
            hardware,
            xid,
            Kind::Discover,
            &[(option::REQUESTED_ADDRESS, wanted)],
        ),
    )
}

/// An ARP request from `hardware`, broadcast: the broadcast every host
/// sends.
#[must_use]
pub(crate) fn arp_request(hardware: Address) -> Vec<u8> {
    arp::frame(
        BROADCAST,
        hardware,
        &Packet {
            operation: Operation::Request,
            sender_hardware: hardware,
            sender_address: Ipv4Addr::new(192, 0, 2, 1),
            target_hardware: [0; 6],
            target_address: Ipv4Addr::new(192, 0, 2, 2),
        },
    )
}

/// A DHCP server's answer, as a client reads it: the transaction, the
/// client it is for, the message type, the address it is for, and the
/// server's identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Answered {
    /// The client's transaction.
    pub(crate) xid: u32,
    /// The hardware address of the client it is for (`chaddr`), which a
    /// server copies from the message it answers (RFC 2131, 4.3.1).
    pub(crate) hardware: Address,
    /// The message type.
    pub(crate) kind: Kind,
    /// The address it is for (`yiaddr`).
    pub(crate) address: Ipv4Addr,
    /// The server's identifier (option 54), where it says one.
    pub(crate) server: Option<Ipv4Addr>,
    /// The hardware address it was sent from: the server's card, which a
    /// client's release is sent to.
    pub(crate) from: Address,
}

/// A DHCP server's answer, where `frame` is one: an IPv4 datagram in an
/// untagged Ethernet II frame from port 67 to 68, a server's DHCP message,
/// each as atomos-dhcp reads it -- its UDP checksum unheld, as nothing
/// says whether it is ready.
#[must_use]
pub(crate) fn answered(frame: &[u8]) -> Option<Answered> {
    let frame = ethernet::read(frame)
        .ok()
        .filter(|frame| frame.ethertype == IPV4)?;
    // Read off a packet socket without the kernel's auxiliary data: a
    // server's checksum left to its card's offload, which a virtual wire
    // never completes, is passed over.
    let datagram = datagram::read(frame.payload, Checksum::NotReady).ok()?;
    if (datagram.source.port(), datagram.destination.port()) != (SERVER_PORT, CLIENT_PORT) {
        return None;
    }
    let message = message::read(datagram.payload.bytes())
        .ok()
        .filter(|message| message.op == Op::Reply)?;
    Some(Answered {
        xid: message.transaction,
        hardware: message.hardware.0,
        kind: message.kind,
        address: message.your_address,
        server: message.options.server_identifier().and_then(Result::ok),
        from: frame.source,
    })
}

/// Whether `frame` is a DHCP client's message to a server: IPv4 in an
/// untagged Ethernet II frame, UDP from port 68 to 67.
#[must_use]
pub(crate) fn to_a_server(frame: &[u8]) -> bool {
    frame::walk(frame).is_some_and(|walked| {
        walked.tag.is_none()
            && matches!(
                walked.network,
                Network::Ipv4(_, Transport::Udp(udp)) if (udp.header.source_port, udp.header.destination_port) == (CLIENT_PORT, SERVER_PORT)
            )
    })
}

/// `frame` with a VLAN tag of `vlan` put in after its hardware addresses;
/// a frame too short for its header left as it is.
#[must_use]
pub(crate) fn tagged(frame: &[u8], vlan: u16) -> Vec<u8> {
    ethernet::read(frame).map_or_else(
        |_| frame.to_vec(),
        |read| {
            ethernet::write_tagged(
                read.destination,
                read.source,
                Tag::of(vlan),
                read.ethertype,
                read.payload,
            )
        },
    )
}

/// `frame` with a service tag of 802.1ad's, numbered `vlan`, put in after
/// its hardware addresses: a tag that names no VLAN device atomos makes.
#[must_use]
pub(crate) fn serviced(frame: &[u8], vlan: u16) -> Vec<u8> {
    ethernet::read(frame).map_or_else(
        |_| frame.to_vec(),
        |read| {
            let mut inner = Vec::with_capacity(ethernet::TAG + read.payload.len());
            inner.extend(Tag::of(vlan).word().to_be_bytes());
            inner.extend(read.ethertype.to_be_bytes());
            inner.extend(read.payload);
            ethernet::write(
                read.destination,
                read.source,
                ethernet::SERVICE_VLAN,
                &inner,
            )
        },
    )
}

/// Where a DHCP message holds the length of the client's hardware address
/// (`hlen`, RFC 2131 section 2): behind its op and its hardware type.
const HARDWARE_LENGTH: usize = 2;

/// A neighbour's LLDP announcement from `hardware` to the nearest bridge:
/// its three mandatory TLVs -- the chassis and the port, each by the
/// hardware address, a time to live of two minutes -- and the end.
#[must_use]
pub(crate) fn announcement(hardware: Address) -> Vec<u8> {
    let mut payload = vec![0x02, 0x07, 0x04];
    payload.extend_from_slice(&hardware);
    payload.extend_from_slice(&[0x04, 0x07, 0x03]);
    payload.extend_from_slice(&hardware);
    payload.extend_from_slice(&[0x06, 0x02, 0x00, 0x78, 0x00, 0x00]);
    ethernet::write(NEAREST_BRIDGE, hardware, LLDP, &payload)
}

/// `frame`, a message of [`discovery`]'s, as a server's answer to a
/// client is sent: from port 67 to port 68.
#[must_use]
pub(crate) fn to_a_client(frame: &[u8]) -> Vec<u8> {
    to_port(&from_port(frame, 67), 68)
}

/// `frame`, an untagged IPv4 one, written again of the IPv4 header and the
/// payload `change` makes of its packet as read, its options as they were;
/// a frame that is none, or that `change` makes nothing of, left as it is.
fn rewritten(
    frame: &[u8],
    change: impl FnOnce(ipv4::Packet<'_>) -> Option<(ipv4::Header, Vec<u8>)>,
) -> Vec<u8> {
    ethernet::read(frame)
        .ok()
        .filter(|read| read.ethertype == IPV4)
        .and_then(|read| {
            let packet = ipv4::read(read.payload).ok()?;
            let (header, payload) = change(packet)?;
            Some(ethernet::write(
                read.destination,
                read.source,
                IPV4,
                &header.write(packet.options, &payload),
            ))
        })
        .unwrap_or_else(|| frame.to_vec())
}

/// `frame`, an untagged IPv4 one of a UDP datagram, written again of the UDP
/// header and the data `change` makes of the datagram as read, the IPv4
/// header as it was; a frame of no UDP datagram left as it is.
fn redatagrammed(
    frame: &[u8],
    change: impl FnOnce(udp::Datagram<'_>) -> (udp::Header, Vec<u8>),
) -> Vec<u8> {
    rewritten(frame, |packet| {
        let datagram = udp::read(packet.payload)
            .ok()
            .filter(|_| packet.header.protocol == protocol::UDP)?;
        let (header, data) = change(datagram);
        Some((packet.header, header.write(&data)))
    })
}

/// `frame`, an untagged IPv4 one, its IPv4 header saying `version` and
/// `header_words` -- its length in words of four bytes -- whatever it is.
#[must_use]
pub(crate) fn headed(frame: &[u8], version: u8, header_words: u8) -> Vec<u8> {
    rewritten(frame, |packet| {
        Some((
            ipv4::Header {
                version,
                header_words,
                ..packet.header
            },
            packet.payload.to_vec(),
        ))
    })
}

/// `frame`, an untagged IPv4 one, saying in its IPv4 header that the packet
/// is `length` bytes long, whatever it holds.
#[must_use]
pub(crate) fn claiming(frame: &[u8], length: u16) -> Vec<u8> {
    rewritten(frame, |packet| {
        Some((
            ipv4::Header {
                total_length: length,
                ..packet.header
            },
            packet.payload.to_vec(),
        ))
    })
}

/// `frame`, a datagram of [`discovery`]'s or [`request`]'s, sent from the
/// UDP port `port`.
#[must_use]
pub(crate) fn from_port(frame: &[u8], port: u16) -> Vec<u8> {
    redatagrammed(frame, |datagram| {
        (
            udp::Header {
                source_port: port,
                ..datagram.header
            },
            datagram.data.to_vec(),
        )
    })
}

/// `frame`, a datagram of [`discovery`]'s or [`request`]'s, sent to the UDP
/// port `port`: no message to a DHCP server, where `port` is not 67.
#[must_use]
pub(crate) fn to_port(frame: &[u8], port: u16) -> Vec<u8> {
    redatagrammed(frame, |datagram| {
        (
            udp::Header {
                destination_port: port,
                ..datagram.header
            },
            datagram.data.to_vec(),
        )
    })
}

/// `frame` sent from `source`: its Ethernet source replaced, and the
/// hardware address the DHCP message within it names (`chaddr`) left as it
/// was -- a client's address borrowed to ask for another.
#[must_use]
pub(crate) fn sent_from(frame: &[u8], source: Address) -> Vec<u8> {
    ethernet::read(frame).map_or_else(
        |_| frame.to_vec(),
        |read| ethernet::write(read.destination, source, read.ethertype, read.payload),
    )
}

/// `frame`, a client's DHCP message, saying its hardware address is
/// `length` bytes long (`hlen`, RFC 2131, 2).
#[must_use]
pub(crate) fn hardware_length(frame: &[u8], length: u8) -> Vec<u8> {
    redatagrammed(frame, |datagram| {
        let mut message = datagram.data.to_vec();
        if let Some(at) = message.get_mut(HARDWARE_LENGTH) {
            *at = length;
        }
        (datagram.header, message)
    })
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use atomos_dhcp::message::Kind;
    use atomos_packet::checksum::Sum;
    use atomos_packet::{ethernet, udp};
    use proptest::prelude::*;

    use super::{
        ACK, Answered, BROADCAST, MACHINE, SYN, announcement, answered, arp_request, asking_for,
        claiming, discovery, from_port, hardware_length, headed, ipv4, made_up, release, request,
        segment, sent_from, serviced, tagged, to_a_client, to_a_server, to_port, unicast_discovery,
    };

    /// The transaction of the offer `frame` is, where it is one.
    fn offer_of(frame: &[u8]) -> Option<u32> {
        answered(frame)
            .filter(|answer| answer.kind == Kind::Offer)
            .map(|answer| answer.xid)
    }

    #[test]
    fn a_frame_shorter_than_its_ethernet_header_is_no_client_s_message() {
        assert!(!super::to_a_server(&[0; 13]));
    }

    #[test]
    fn a_service_tag_an_announcement_and_an_answer_s_ports_are_written_as_their_standards_say() {
        // 802.1ad's service tag where 802.1Q's would be, its number after.
        let frame = discovery([0x02, 1, 2, 3, 4, 5], 1);
        let serviced = serviced(&frame, 30);
        assert_eq!(&serviced[12..16], &[0x88, 0xa8, 0, 30]);
        assert_eq!(&serviced[..12], &frame[..12]);
        assert_eq!(&serviced[16..], &frame[12..]);
        assert_eq!(&tagged(&frame, 30)[12..16], &[0x81, 0x00, 0, 30]);
        // LLDP's group address and ethertype, the chassis and the port by
        // the hardware address, two minutes to live, the end (802.1AB, 8).
        let hardware = [0x02, 9, 8, 7, 6, 5];
        let announced = announcement(hardware);
        assert_eq!(&announced[..6], &[0x01, 0x80, 0xc2, 0x00, 0x00, 0x0e]);
        assert_eq!(&announced[6..12], &hardware);
        assert_eq!(&announced[12..14], &[0x88, 0xcc]);
        assert_eq!(&announced[14..17], &[0x02, 0x07, 0x04]);
        assert_eq!(&announced[17..23], &hardware);
        assert_eq!(&announced[23..26], &[0x04, 0x07, 0x03]);
        assert_eq!(&announced[32..], &[0x06, 0x02, 0x00, 0x78, 0x00, 0x00]);
        // A server's answer to a client: from 67 to 68, and so no client's
        // message to a server.
        let answer = to_a_client(&frame);
        assert_eq!(&answer[34..38], &[0, 67, 0, 68]);
        assert!(!to_a_server(&answer));
        // A frame too short to hold a datagram's ports is left as it is.
        assert_eq!(to_port(&[0; 20], 68), [0; 20]);
    }

    #[test]
    fn a_made_up_address_is_unicast_and_locally_administered() {
        assert_eq!(made_up([0xff; 6]), [0xfe, 0xff, 0xff, 0xff, 0xff, 0xff]);
        assert_eq!(made_up([0; 6]), [0x02, 0, 0, 0, 0, 0]);
    }

    /// Verifies: REQ-NET-835. Technique: partition. Oracle: specification
    /// (RFC 791 section 3.1: the header's checksum holds over the header).
    #[test]
    fn an_ipv4_header_carries_a_checksum_that_holds() {
        let packet = ipv4(
            Ipv4Addr::new(10, 0, 0, 1),
            Ipv4Addr::new(10, 0, 0, 2),
            6,
            &[],
        );
        assert!(
            Sum::of(&packet[..20]).holds(),
            "a header with its checksum sums to all ones"
        );
        assert_eq!(&packet[2..4], &[0, 20]);
    }

    #[test]
    fn a_discovery_is_a_broadcast_dhcp_message_from_its_hardware() {
        let hardware = [0x02, 1, 2, 3, 4, 5];
        let frame = discovery(hardware, 0x1234_5678);
        assert_eq!(&frame[..6], &BROADCAST);
        assert_eq!(&frame[6..12], &hardware);
        assert_eq!(&frame[12..14], &[0x08, 0x00]);
        assert_eq!(&frame[26..34], &[0, 0, 0, 0, 255, 255, 255, 255]);
        assert_eq!(&frame[34..38], &[0, 68, 0, 67]);
        let message = &frame[42..];
        assert_eq!(&message[..4], &[1, 1, 6, 0]);
        assert_eq!(&message[4..8], &[0x12, 0x34, 0x56, 0x78]);
        assert_eq!(&message[10..12], &[0x80, 0]);
        assert_eq!(&message[28..34], &hardware);
        // The cookie, the message type and the end, padded to BOOTP's 300
        // bytes (RFC 1542, 2.1), as atomos-dhcp writes every message.
        assert_eq!(&message[236..244], &[99, 130, 83, 99, 53, 1, 1, 255]);
        assert_eq!(message.len(), 300);
        assert!(message[244..].iter().all(|byte| *byte == 0));
        assert_eq!(offer_of(&frame), None, "a discovery is no offer");
        assert!(to_a_server(&frame));
        assert!(!to_a_server(&frame[..20]));
    }

    #[test]
    fn a_borrowed_source_leaves_the_hardware_the_message_names() {
        let (own, borrowed) = ([0x02, 1, 2, 3, 4, 5], [0x02, 0, 0, 0, 0, 0x2a]);
        let frame = discovery(own, 3);
        let sent = sent_from(&frame, borrowed);
        assert_eq!(&sent[6..12], &borrowed);
        assert_eq!(&sent[42 + 28..42 + 34], &own);
        assert_eq!(&sent[..6], &frame[..6]);
        assert_eq!(&sent[12..], &frame[12..]);
        let long = hardware_length(&frame, 16);
        assert_eq!(&long[42..46], &[1, 1, 16, 0]);
        assert_eq!(&long[46..], &frame[46..]);
        // Too short a frame to carry either is left as it is.
        assert_eq!(sent_from(&[0; 8], borrowed), [0; 8]);
        assert_eq!(hardware_length(&[0; 8], 16), [0; 8]);
        // Nor is a datagram too short to carry a DHCP message's length.
        let tiny = super::datagram(
            (BROADCAST, own),
            (Ipv4Addr::UNSPECIFIED, Ipv4Addr::BROADCAST),
            (68, 67),
            &[1, 1],
        );
        assert_eq!(hardware_length(&tiny, 16), tiny);
    }

    #[test]
    fn a_header_s_first_byte_its_length_and_a_datagram_s_port_are_changed_alone() {
        let frame = discovery([0x02, 1, 2, 3, 4, 5], 3);
        let unchanged_but = |changed: &[u8], at: std::ops::Range<usize>| {
            assert_eq!(&changed[..at.start], &frame[..at.start]);
            assert_eq!(&changed[at.end..], &frame[at.end..]);
        };
        let sixth = headed(&frame, 6, 5);
        assert_eq!(sixth[14], 0x65);
        unchanged_but(&sixth, 14..15);
        let short = claiming(&frame, 20);
        assert_eq!(&short[16..18], &[0, 20]);
        unchanged_but(&short, 16..18);
        let relayed = from_port(&frame, 67);
        assert_eq!(&relayed[34..38], &[0, 67, 0, 67]);
        unchanged_but(&relayed, 34..36);
        // Too short a frame to carry any is left as it is.
        assert_eq!(headed(&[0; 8], 6, 5), [0; 8]);
        assert_eq!(claiming(&[0; 8], 20), [0; 8]);
        assert_eq!(from_port(&[0; 8], 67), [0; 8]);
    }

    #[test]
    fn a_forged_field_is_the_field_s_behind_an_ipv4_header_s_options_too() {
        let plain = discovery([0x02, 1, 2, 3, 4, 5], 3);
        let read = ethernet::read(&plain).expect("a frame");
        let packet = atomos_packet::ipv4::read(read.payload).expect("a packet");
        let options = [1, 1, 1, 0];
        let header = atomos_packet::ipv4::Header {
            header_words: 6,
            total_length: packet.header.total_length + 4,
            ..packet.header
        }
        .sealed(&options);
        let optioned = ethernet::write(
            read.destination,
            read.source,
            ethernet::IPV4,
            &header.write(&options, packet.payload),
        );
        let opened = |frame: &[u8]| {
            let packet = atomos_packet::ipv4::read(ethernet::read(frame).expect("a frame").payload)
                .expect("a packet");
            let datagram = udp::read(packet.payload).expect("a datagram");
            (
                packet.header,
                packet.options.to_vec(),
                datagram.header,
                datagram.data.to_vec(),
            )
        };
        let (_, kept, transport, message) = opened(&optioned);
        let (_, relayed_options, relayed, relayed_message) = opened(&from_port(&optioned, 67));
        assert_eq!(relayed.source_port, 67);
        assert_eq!(
            (relayed_options, relayed_message),
            (kept.clone(), message.clone())
        );
        let (_, long_options, long_transport, long) = opened(&hardware_length(&optioned, 16));
        assert_eq!((long[2], &long[3..]), (16, &message[3..]));
        assert_eq!((long_options, long_transport), (kept, transport));
        // Claiming no room past the header and its options: the total length
        // alone changed, the options and what follows them kept.
        let short = claiming(&optioned, 24);
        assert_eq!(&short[16..18], &[0, 24]);
        assert_eq!(
            (&short[..16], &short[18..]),
            (&optioned[..16], &optioned[18..])
        );
        let sixth = headed(&optioned, 6, 6);
        assert_eq!(sixth[14], 0x66);
        assert_eq!(&sixth[15..], &optioned[15..]);
        // A frame of no IPv4 packet, or of no UDP datagram, is left as it is.
        assert_eq!(claiming(&sixth, 20), sixth);
        let arp = arp_request([0x02; 6]);
        assert_eq!(headed(&arp, 6, 5), arp);
        let tcp = segment([0x02; 6], (Ipv4Addr::LOCALHOST, Ipv4Addr::LOCALHOST), SYN);
        assert_eq!(from_port(&tcp, 67), tcp);
    }

    #[test]
    fn an_offer_is_known_by_its_ports_its_cookie_and_its_type() {
        let mut offer = discovery([0x02; 6], 7);
        offer[34..38].copy_from_slice(&[0, 67, 0, 68]);
        offer[42] = 2;
        offer[42 + 242] = 2;
        assert_eq!(offer_of(&offer), Some(7));
        assert!(!to_a_server(&offer));
        let mut acknowledgement = offer.clone();
        acknowledgement[42 + 242] = 5;
        assert_eq!(offer_of(&acknowledgement), None);
        let mut uncookied = offer.clone();
        uncookied[42 + 236] = 0;
        assert_eq!(offer_of(&uncookied), None);
        assert_eq!(
            offer_of(&tagged(&offer, 10)),
            None,
            "a tagged frame is the VLAN's"
        );
        assert_eq!(offer_of(&offer[..13]), None);
        assert_eq!(offer_of(&offer[..40]), None);
        let mut tcp = offer.clone();
        tcp[23] = 6;
        assert_eq!(offer_of(&tcp), None);
        let mut six = offer;
        six[14] = 0x65;
        assert_eq!(offer_of(&six), None);
    }

    #[test]
    fn a_request_names_the_address_offered_and_its_server() {
        let hardware = [0x02, 1, 2, 3, 4, 5];
        let offered = Ipv4Addr::new(10, 30, 0, 100);
        let server = Ipv4Addr::new(10, 30, 0, 1);
        let frame = request(hardware, 9, (offered, server));
        assert!(to_a_server(&frame));
        let options = &frame[42 + 240..];
        assert_eq!(
            &options[..16],
            &[53, 1, 3, 50, 4, 10, 30, 0, 100, 54, 4, 10, 30, 0, 1, 255]
        );
        assert!(options[16..].iter().all(|byte| *byte == 0), "padding");
        let unicast = unicast_discovery(hardware, 9, server);
        assert_eq!(&unicast[..6], &MACHINE);
        assert_eq!(&unicast[26..34], &[0, 0, 0, 0, 10, 30, 0, 1]);
        assert!(to_a_server(&unicast));
        let arp = arp_request(hardware);
        assert_eq!(&arp[..6], &BROADCAST);
        assert_eq!(&arp[12..14], &[0x08, 0x06]);
        assert_eq!(arp.len(), 14 + 28);
    }

    #[test]
    fn a_release_is_unicast_from_the_address_given_back_and_names_it_and_its_server() {
        // Oracle: RFC 2131, 4.4.6 and table 5 -- a DHCPRELEASE carries the
        // client's address in `ciaddr`, the server's identifier, and no
        // address asked for; a client in BOUND unicasts it to the server.
        let hardware = [0x02, 1, 2, 3, 4, 5];
        let server_hardware = [0x52, 0x54, 0, 0xa1, 0, 2];
        let leased = Ipv4Addr::new(10, 30, 0, 100);
        let server = Ipv4Addr::new(10, 30, 0, 1);
        let frame = release((hardware, server_hardware), 9, (leased, server));
        assert_eq!(&frame[..6], &server_hardware);
        assert_eq!(&frame[6..12], &hardware);
        assert_eq!(&frame[26..34], &[10, 30, 0, 100, 10, 30, 0, 1]);
        assert!(to_a_server(&frame));
        // Op, the broadcast bit unset, `ciaddr` the address given back.
        assert_eq!(frame[42], 1);
        assert_eq!(&frame[42 + 10..42 + 12], &[0, 0]);
        assert_eq!(&frame[42 + 12..42 + 16], &[10, 30, 0, 100]);
        let options = &frame[42 + 240..];
        assert_eq!(&options[..10], &[53, 1, 7, 54, 4, 10, 30, 0, 1, 255]);
        // A discovery asking for the address given back: broadcast, from
        // nothing, the address asked for by option 50.
        let asked = asking_for(hardware, 11, leased);
        assert_eq!(&asked[..6], &BROADCAST);
        assert_eq!(&asked[26..34], &[0, 0, 0, 0, 255, 255, 255, 255]);
        assert!(to_a_server(&asked));
        assert_eq!(
            &asked[42 + 240..42 + 250],
            &[53, 1, 1, 50, 4, 10, 30, 0, 100, 255]
        );
    }

    #[test]
    fn an_answer_is_read_by_its_transaction_client_type_address_and_server() {
        let mut ack = request(
            [0x02; 6],
            7,
            (Ipv4Addr::new(10, 30, 0, 100), Ipv4Addr::new(10, 30, 0, 1)),
        );
        ack[34..38].copy_from_slice(&[0, 67, 0, 68]);
        ack[42] = 2;
        ack[42 + 16..42 + 20].copy_from_slice(&[10, 30, 0, 100]);
        ack[42 + 242] = 5;
        assert_eq!(
            answered(&ack),
            Some(Answered {
                xid: 7,
                hardware: [0x02; 6],
                kind: Kind::Ack,
                address: Ipv4Addr::new(10, 30, 0, 100),
                server: Some(Ipv4Addr::new(10, 30, 0, 1)),
                // The card it came from: here the request's sender's.
                from: [0x02; 6],
            })
        );
        assert_eq!(offer_of(&ack), None);
        // A frame cut short is no datagram its IPv4 header's length says.
        let mut cut = ack.clone();
        cut.truncate(42 + 247);
        assert_eq!(answered(&cut), None);
        // Nor is a reply from another port, or a client's message.
        let mut other_port = ack.clone();
        other_port[34..36].copy_from_slice(&[0, 68]);
        assert_eq!(answered(&other_port), None);
        let mut from_a_client = ack.clone();
        from_a_client[42] = 1;
        assert_eq!(answered(&from_a_client), None);
        let mut udp = ack;
        udp[23] = 6;
        assert_eq!(answered(&udp), None);
    }

    #[test]
    fn a_segment_carries_its_flags_where_tcp_has_them() {
        let frame = segment(
            [0x02; 6],
            (Ipv4Addr::new(192, 0, 2, 1), Ipv4Addr::new(10, 0, 0, 1)),
            SYN | ACK,
        );
        assert_eq!(&frame[..6], &MACHINE);
        assert_eq!(frame[23], 6);
        assert_eq!(frame[34 + 13], SYN | ACK);
        assert_eq!(frame.len(), 14 + 20 + 20);
        let with = tagged(&frame, 0x0abc);
        assert_eq!(&with[12..16], &[0x81, 0x00, 0x0a, 0xbc]);
        assert_eq!(&with[16..], &frame[12..]);
        // A frame too short for its header is left as it is.
        assert_eq!(tagged(&frame[..13], 0x0abc), &frame[..13]);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn whether_a_frame_is_an_offer_is_answered_for_any_bytes(
            frame in proptest::collection::vec(any::<u8>(), 0..400),
        ) {
            let _ = answered(&frame);
            let _ = to_a_server(&frame);
        }
    }
}
