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

/// The broadcast hardware address.
pub(crate) const BROADCAST: [u8; 6] = [0xff; 6];

/// The hardware address frames are sent to that are for the machine itself.
pub(crate) const MACHINE: [u8; 6] = [0x52, 0x54, 0x00, 0x00, 0x00, 0x01];

/// IPv4's ethertype.
const IPV4: u16 = 0x0800;

/// ARP's.
const ARP: u16 = 0x0806;

/// 802.1Q's ethertype: a VLAN tag.
const VLAN: u16 = 0x8100;

/// 802.1ad's: a service tag, which names no VLAN device atomos makes.
const SERVICE: u16 = 0x88a8;

/// IEEE 802.1AB's: a neighbour's LLDP announcement.
const LLDP: u16 = 0x88cc;

/// LLDP's nearest-bridge group address, which every agent announces to
/// (IEEE 802.1AB, 7.1).
const NEAREST_BRIDGE: [u8; 6] = [0x01, 0x80, 0xc2, 0x00, 0x00, 0x0e];

/// TCP's and UDP's numbers among IPv4's protocols.
const TCP: u8 = 6;
const UDP: u8 = 17;

/// TCP's flags, as its header's thirteenth byte holds them: FIN, the
/// sender's last.
pub(crate) const FIN: u8 = 0x01;
/// SYN, a connection asked for.
pub(crate) const SYN: u8 = 0x02;
/// ACK, what the other side sent acknowledged.
pub(crate) const ACK: u8 = 0x10;

/// A hardware address of the daemon's making, from any six bytes: unicast,
/// and locally administered (IEEE 802, the second bit of the first byte),
/// so that it is never a vendor's.
#[must_use]
pub(crate) fn made_up(bytes: [u8; 6]) -> [u8; 6] {
    let mut address = bytes;
    address[0] = (address[0] & 0xfc) | 0x02;
    address
}

/// An Ethernet II frame from `source` to `destination` of `ethertype`.
fn ethernet(destination: [u8; 6], source: [u8; 6], ethertype: u16, payload: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(14 + payload.len());
    frame.extend_from_slice(&destination);
    frame.extend_from_slice(&source);
    frame.extend_from_slice(&ethertype.to_be_bytes());
    frame.extend_from_slice(payload);
    frame
}

/// An IPv4 packet from `from` to `to` of `protocol`, unfragmented, its
/// header's checksum right.
fn ipv4(from: Ipv4Addr, to: Ipv4Addr, protocol: u8, payload: &[u8]) -> Vec<u8> {
    let length = u16::try_from(20 + payload.len()).unwrap_or(u16::MAX);
    let mut header = vec![0x45, 0];
    header.extend_from_slice(&length.to_be_bytes());
    header.extend_from_slice(&[0, 0, 0x40, 0, 64, protocol, 0, 0]);
    header.extend_from_slice(&from.octets());
    header.extend_from_slice(&to.octets());
    let sum = checksum(&header);
    header[10..12].copy_from_slice(&sum.to_be_bytes());
    header.extend_from_slice(payload);
    header
}

/// The Internet checksum (RFC 1071) of `bytes`.
#[must_use]
pub(crate) fn checksum(bytes: &[u8]) -> u16 {
    let mut sum: u32 = bytes
        .chunks(2)
        .map(|pair| u32::from(u16::from_be_bytes([pair[0], *pair.get(1).unwrap_or(&0)])))
        .sum();
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !u16::try_from(sum).unwrap_or(0)
}

/// A TCP segment's header alone, with `flags`, from port 40,000 to 443.
fn tcp(flags: u8) -> Vec<u8> {
    let mut header = vec![0x9c, 0x40, 0x01, 0xbb, 0, 0, 0, 1, 0, 0, 0, 0, 0x50, flags];
    header.extend_from_slice(&[0xff, 0xff, 0, 0, 0, 0]);
    header
}

/// A frame of a TCP segment with `flags`, from `from` to `to`, sent to the
/// machine by `source`.
#[must_use]
pub(crate) fn segment(source: [u8; 6], (from, to): (Ipv4Addr, Ipv4Addr), flags: u8) -> Vec<u8> {
    ethernet(MACHINE, source, IPV4, &ipv4(from, to, TCP, &tcp(flags)))
}

/// A frame of a UDP datagram from `from` to `to`, ports and payload as
/// given, its checksum none -- which IPv4 allows.
fn datagram(
    (destination, source): ([u8; 6], [u8; 6]),
    (from, to): (Ipv4Addr, Ipv4Addr),
    (from_port, to_port): (u16, u16),
    payload: &[u8],
) -> Vec<u8> {
    let length = u16::try_from(8 + payload.len()).unwrap_or(u16::MAX);
    let mut udp = Vec::with_capacity(8 + payload.len());
    udp.extend_from_slice(&from_port.to_be_bytes());
    udp.extend_from_slice(&to_port.to_be_bytes());
    udp.extend_from_slice(&length.to_be_bytes());
    udp.extend_from_slice(&[0, 0]);
    udp.extend_from_slice(payload);
    ethernet(destination, source, IPV4, &ipv4(from, to, UDP, &udp))
}

/// A DHCP client's message from `hardware`, with the transaction `xid`,
/// of the message type `kind` and the options `options` after it, asking
/// to be answered by broadcast -- so that the answer reaches the wire
/// whatever address it was for (RFC 2131, 4.1, the broadcast bit): as
/// atomos-dhcp writes it, the codec the machine's own client speaks.
fn client_message(hardware: [u8; 6], xid: u32, kind: Kind, options: &[(u8, Ipv4Addr)]) -> Vec<u8> {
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
pub(crate) fn discovery(hardware: [u8; 6], xid: u32) -> Vec<u8> {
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
pub(crate) fn unicast_discovery(hardware: [u8; 6], xid: u32, server: Ipv4Addr) -> Vec<u8> {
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
    hardware: [u8; 6],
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

/// An ARP request from `hardware`, broadcast: the broadcast every host
/// sends.
#[must_use]
pub(crate) fn arp_request(hardware: [u8; 6]) -> Vec<u8> {
    let mut payload = vec![0, 1, 8, 0, 6, 4, 0, 1];
    payload.extend_from_slice(&hardware);
    payload.extend_from_slice(&[192, 0, 2, 1]);
    payload.extend_from_slice(&[0; 6]);
    payload.extend_from_slice(&[192, 0, 2, 2]);
    ethernet(BROADCAST, hardware, ARP, &payload)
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
    pub(crate) hardware: [u8; 6],
    /// The message type.
    pub(crate) kind: Kind,
    /// The address it is for (`yiaddr`).
    pub(crate) address: Ipv4Addr,
    /// The server's identifier (option 54), where it says one.
    pub(crate) server: Option<Ipv4Addr>,
}

/// A DHCP server's answer, where `frame` is one: an IPv4 datagram in an
/// untagged Ethernet II frame from port 67 to 68, a server's DHCP message,
/// each as atomos-dhcp reads it -- its UDP checksum unheld, as nothing
/// says whether it is ready.
#[must_use]
pub(crate) fn answered(frame: &[u8]) -> Option<Answered> {
    if frame.get(12..14) != Some(&IPV4.to_be_bytes()[..]) {
        return None;
    }
    // Read off a packet socket without the kernel's auxiliary data: a
    // server's checksum left to its card's offload, which a virtual wire
    // never completes, is passed over.
    let datagram = datagram::read(frame.get(NETWORK..)?, Checksum::NotReady).ok()?;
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
    })
}

/// Whether `frame` is a DHCP client's message to a server: IPv4 in Ethernet
/// II, UDP from port 68 to 67.
#[must_use]
pub(crate) fn to_a_server(frame: &[u8]) -> bool {
    let Some(ip) = frame.get(14..) else {
        return false;
    };
    let udp = ip
        .first()
        .and_then(|first| ip.get(usize::from(first & 0x0f) * 4..));
    frame.get(12..14) == Some(&IPV4.to_be_bytes()[..])
        && ip.get(9) == Some(&UDP)
        && udp.and_then(|udp| udp.get(0..4)) == Some(&[0, 68, 0, 67][..])
}

/// `frame` with a VLAN tag of `vlan` put in after its hardware addresses.
#[must_use]
pub(crate) fn tagged(frame: &[u8], vlan: u16) -> Vec<u8> {
    tagged_as(frame, VLAN, vlan)
}

/// `frame` with a service tag of 802.1ad's, numbered `vlan`, put in after
/// its hardware addresses.
#[must_use]
pub(crate) fn serviced(frame: &[u8], vlan: u16) -> Vec<u8> {
    tagged_as(frame, SERVICE, vlan)
}

/// `frame` with a tag of `ethertype` numbered `vlan` put in after its
/// hardware addresses.
fn tagged_as(frame: &[u8], ethertype: u16, vlan: u16) -> Vec<u8> {
    let mut out = frame.get(..12).unwrap_or_default().to_vec();
    out.extend_from_slice(&ethertype.to_be_bytes());
    out.extend_from_slice(&vlan.to_be_bytes());
    out.extend_from_slice(frame.get(12..).unwrap_or_default());
    out
}

/// A neighbour's LLDP announcement from `hardware` to the nearest bridge:
/// its three mandatory TLVs -- the chassis and the port, each by the
/// hardware address, a time to live of two minutes -- and the end.
#[must_use]
pub(crate) fn announcement(hardware: [u8; 6]) -> Vec<u8> {
    let mut payload = vec![0x02, 0x07, 0x04];
    payload.extend_from_slice(&hardware);
    payload.extend_from_slice(&[0x04, 0x07, 0x03]);
    payload.extend_from_slice(&hardware);
    payload.extend_from_slice(&[0x06, 0x02, 0x00, 0x78, 0x00, 0x00]);
    ethernet(NEAREST_BRIDGE, hardware, LLDP, &payload)
}

/// `frame`, a message of [`discovery`]'s, as a server's answer to a
/// client is sent: from port 67 to port 68.
#[must_use]
pub(crate) fn to_a_client(frame: &[u8]) -> Vec<u8> {
    to_port(&from_port(frame, 67), 68)
}

/// Where the IPv4 header begins in an untagged frame: behind Ethernet's.
const NETWORK: usize = 14;

/// Where the UDP header begins in a frame of [`discovery`]'s or
/// [`request`]'s: behind an IPv4 header of no options.
const TRANSPORT: usize = NETWORK + 20;

/// Where a client's DHCP message begins in a frame of [`discovery`]'s or
/// [`request`]'s: behind Ethernet's header, an IPv4 header of no options
/// and UDP's.
const MESSAGE: usize = TRANSPORT + 8;

/// `frame`, an untagged IPv4 one, with `first` the first byte of its IPv4
/// header: its version, and its header's length in words of four bytes.
#[must_use]
pub(crate) fn headed(frame: &[u8], first: u8) -> Vec<u8> {
    let mut out = frame.to_vec();
    if let Some(at) = out.get_mut(NETWORK) {
        *at = first;
    }
    out
}

/// `frame`, an untagged IPv4 one, saying in its IPv4 header that the packet
/// is `length` bytes long, whatever it holds.
#[must_use]
pub(crate) fn claiming(frame: &[u8], length: u16) -> Vec<u8> {
    let mut out = frame.to_vec();
    if let Some(at) = out.get_mut(NETWORK + 2..NETWORK + 4) {
        at.copy_from_slice(&length.to_be_bytes());
    }
    out
}

/// `frame`, a datagram of [`discovery`]'s or [`request`]'s, sent from the
/// UDP port `port`.
#[must_use]
pub(crate) fn from_port(frame: &[u8], port: u16) -> Vec<u8> {
    let mut out = frame.to_vec();
    if let Some(at) = out.get_mut(TRANSPORT..TRANSPORT + 2) {
        at.copy_from_slice(&port.to_be_bytes());
    }
    out
}

/// `frame`, a datagram of [`discovery`]'s or [`request`]'s, sent to the UDP
/// port `port`: no message to a DHCP server, where `port` is not 67.
#[must_use]
pub(crate) fn to_port(frame: &[u8], port: u16) -> Vec<u8> {
    let mut out = frame.to_vec();
    if let Some(at) = out.get_mut(TRANSPORT + 2..TRANSPORT + 4) {
        at.copy_from_slice(&port.to_be_bytes());
    }
    out
}

/// `frame` sent from `source`: its Ethernet source replaced, and the
/// hardware address the DHCP message within it names (`chaddr`) left as it
/// was -- a client's address borrowed to ask for another.
#[must_use]
pub(crate) fn sent_from(frame: &[u8], source: [u8; 6]) -> Vec<u8> {
    let mut out = frame.to_vec();
    if let Some(at) = out.get_mut(6..12) {
        at.copy_from_slice(&source);
    }
    out
}

/// `frame`, a client's DHCP message, saying its hardware address is
/// `length` bytes long (`hlen`, RFC 2131, 2).
#[must_use]
pub(crate) fn hardware_length(frame: &[u8], length: u8) -> Vec<u8> {
    let mut out = frame.to_vec();
    if let Some(at) = out.get_mut(MESSAGE + 2) {
        *at = length;
    }
    out
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use atomos_dhcp::message::Kind;
    use proptest::prelude::*;

    use super::{
        ACK, Answered, BROADCAST, MACHINE, SYN, announcement, answered, arp_request, checksum,
        claiming, discovery, from_port, hardware_length, headed, ipv4, made_up, request, segment,
        sent_from, serviced, tagged, to_a_client, to_a_server, to_port, unicast_discovery,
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

    #[test]
    fn an_ipv4_header_carries_the_checksum_rfc_1071_gives() {
        // RFC 1071's own example, 4.1: 0x0001, 0xf203, 0xf4f5, 0xf6f7.
        assert_eq!(
            checksum(&[0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7]),
            !0xddf2
        );
        assert_eq!(checksum(&[0xff]), 0x00ff);
        let packet = ipv4(
            Ipv4Addr::new(10, 0, 0, 1),
            Ipv4Addr::new(10, 0, 0, 2),
            6,
            &[],
        );
        assert_eq!(
            checksum(&packet[..20]),
            0,
            "a header with its sum sums to nought"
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
    }

    #[test]
    fn a_header_s_first_byte_its_length_and_a_datagram_s_port_are_changed_alone() {
        let frame = discovery([0x02, 1, 2, 3, 4, 5], 3);
        let unchanged_but = |changed: &[u8], at: std::ops::Range<usize>| {
            assert_eq!(&changed[..at.start], &frame[..at.start]);
            assert_eq!(&changed[at.end..], &frame[at.end..]);
        };
        let sixth = headed(&frame, 0x65);
        assert_eq!(sixth[14], 0x65);
        unchanged_but(&sixth, 14..15);
        let short = claiming(&frame, 20);
        assert_eq!(&short[16..18], &[0, 20]);
        unchanged_but(&short, 16..18);
        let relayed = from_port(&frame, 67);
        assert_eq!(&relayed[34..38], &[0, 67, 0, 67]);
        unchanged_but(&relayed, 34..36);
        // Too short a frame to carry any is left as it is.
        assert_eq!(headed(&[0; 8], 0x65), [0; 8]);
        assert_eq!(claiming(&[0; 8], 20), [0; 8]);
        assert_eq!(from_port(&[0; 8], 67), [0; 8]);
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
