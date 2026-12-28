// SPDX-License-Identifier: Apache-2.0

//! A server of the link that is not this machine, read off a frame of a
//! network the router serves (roadmap M5.285, finding attack-r11-2): a
//! `DHCPv4` server's message, and an IPv6 router advertisement -- the two
//! roles a device takes over every client of the network with, as their
//! address's, router's and resolver's giver.
//!
//! **This machine's own frames by the way they came, never by an address.**
//! A capture socket of all protocols is handed the frames its card sends
//! as well as those it receives, and the kernel says which a frame was
//! ([`Direction`], from `PACKET_OUTGOING`); a frame this machine sent is
//! never another's, and a frame that came in is never this machine's,
//! whatever addresses a neighbour forged into it.
//!
//! **A `DHCPv4` server that answers only by unicast is found without asking.**
//! A client in the selecting state broadcasts its DHCPREQUEST, which names
//! the server it chose by its identifier (option 54, RFC 2131 section
//! 4.3.2): an identifier not this machine's names another server, though
//! its offer never reached the router's port. So the router never sends a
//! DHCPDISCOVER of its own to find one.
//!
//! **What reaches no port of the router, and is the switch's to stop.** A
//! router advertisement sent by unicast -- solicited, or to one victim's
//! hardware address -- and a `DHCPv6` server's answers, which go to the
//! asking client alone, never reach the router's port; asking for them
//! would need a link-local IPv6 address on a served network, which Q-570
//! rules out. An advertisement a host discards (RFC 4861 section 6.1.2:
//! not sent on the link, from no link-local address, of another code, its
//! checksum or an option broken) is no router to any host. One whose
//! every lifetime is nought gives no route, prefix or resolver for a time
//! and has no end to clear its finding by, so it is said as nothing,
//! though a host still takes its hop limit, timers and link MTU, and its
//! managed and other flags still send a host that keeps IPv6 on to ask
//! `DHCPv6` (RFC 4861 section 6.3.4). Only the switch's RA guard (RFC
//! 6105) and DHCPv6-Shield (RFC 7610) stop these (the finding
//! `control-plane-at-the-switch`).
//!
//! Each message is read by its format's one reader: DHCP's by
//! `atomos-dhcp` (decision 0137), a router advertisement by
//! `atomos-packet` (decision 0440).

use std::net::{IpAddr, Ipv4Addr};

use atomos_dhcp::message::{self as dhcp, Kind};
use atomos_dhcp::option;
use atomos_ip_address::Scope;
use atomos_packet::checksum::ipv6_pseudo_header;
use atomos_packet::discovery::{self, INFINITE, ROUTER_ADVERTISEMENT};
use atomos_packet::{ethernet, icmp, protocol};

use super::{Ip, Packet, Transport};

/// The way a frame came by the card its capture socket is bound to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Direction {
    /// From another device: to this machine, to a group, or heard.
    Arrived,
    /// Sent by this machine (`PACKET_OUTGOING`).
    Sent,
}

/// The role a server of the link takes over the network's clients.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Role {
    /// An IPv6 router, by its router advertisements (RFC 4861 section 4.2).
    Ipv6Router,
    /// A `DHCPv4` server (RFC 2131).
    DhcpServer,
}

impl Role {
    /// Both, in their order.
    pub const ALL: [Self; 2] = [Self::Ipv6Router, Self::DhcpServer];

    /// The finding it is said by, the network's name after a `/`.
    #[must_use]
    pub const fn finding(self) -> &'static str {
        match self {
            Self::Ipv6Router => "rogue-ipv6-router",
            Self::DhcpServer => "rogue-dhcp-server",
        }
    }
}

/// How long the clients keep what a server told them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Lifetime {
    /// For so many seconds.
    Seconds(u32),
    /// For ever: a lifetime of all ones (RFC 4861 section 4.6.2, RFC 2131
    /// section 3.3).
    Infinite,
    /// Not said by the message: a DHCPNAK, an answer to a DHCPINFORM, a
    /// client's request that names its server -- the server's own messages
    /// say how long, where they reach this machine.
    Unsaid,
}

impl Lifetime {
    /// The lifetime `seconds` says, all ones for ever.
    #[must_use]
    pub const fn of(seconds: u32) -> Self {
        if seconds == INFINITE {
            Self::Infinite
        } else {
            Self::Seconds(seconds)
        }
    }
}

/// How the server was seen.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Evidence {
    /// It sent the frame, from this hardware address.
    Sent(ethernet::Address),
    /// A client's broadcast request named it as the server it chose: the
    /// client's hardware address.
    Named(ethernet::Address),
}

/// A server of the link that is not this machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct LinkServer {
    /// Its role.
    pub role: Role,
    /// The address the clients know it by: a router's source address, a
    /// DHCP server's identifier (its message's source where it names
    /// none).
    pub address: IpAddr,
    /// How it was seen.
    pub evidence: Evidence,
    /// How long the clients keep what it told them.
    pub lifetime: Lifetime,
}

/// The server of the link `packet` says that is not this machine, where it
/// says one: `direction` the way the frame came, `own` this machine's IPv4
/// addresses on the network.
#[must_use]
pub fn server(packet: &Packet<'_>, direction: Direction, own: &[Ipv4Addr]) -> Option<LinkServer> {
    if direction == Direction::Sent {
        return None;
    }
    let ip = packet.ip?;
    match packet.transport {
        Transport::Icmp(message) if message.kind == ROUTER_ADVERTISEMENT => router(packet, &ip),
        Transport::Udp(udp)
            if udp.source_port == dhcp::SERVER_PORT
                || udp.destination_port == dhcp::SERVER_PORT =>
        {
            dhcp_server(packet, ip.source, udp.source_port, udp.payload, own)
        }
        _ => None,
    }
}

/// The router `ip`, an `ICMPv6` message of a router advertisement's type,
/// says, where a host would take it as one (RFC 4861 section 6.1.2): its
/// hop limit 255 -- it was sent on this link --, its source link-local,
/// its code nought, its checksum holding and its options reading, and
/// something in it kept for a time.
fn router(packet: &Packet<'_>, ip: &Ip<'_>) -> Option<LinkServer> {
    let (IpAddr::V6(source), IpAddr::V6(destination)) = (ip.source, ip.destination) else {
        return None;
    };
    let message = icmp::read(ip.payload).ok()?;
    let length = u32::try_from(ip.payload.len()).ok()?;
    let held = message.checksum_holds(ipv6_pseudo_header(
        source,
        destination,
        protocol::ICMPV6,
        length,
    ));
    if ip.hop_limit != 255
        || atomos_ip_address::scope(ip.source) != Scope::LinkLocal
        || message.header.code != 0
        || !held
    {
        return None;
    }
    let longest = discovery::read(message).ok()?.longest_lifetime()?;
    (longest > 0).then_some(LinkServer {
        role: Role::Ipv6Router,
        address: ip.source,
        evidence: Evidence::Sent(packet.source),
        lifetime: Lifetime::of(longest),
    })
}

/// How long a DHCP message gives its address for: its lease time
/// (option 51), unsaid where it names none.
fn lease(message: &dhcp::Message) -> Lifetime {
    message
        .options
        .get(option::LEASE_TIME)
        .and_then(|value| option::seconds(value).ok())
        .map_or(Lifetime::Unsaid, Lifetime::of)
}

/// The `DHCPv4` server the message `payload` of a datagram from `source`
/// and its port `from` says, not of `own`: its own message, or a client's
/// request in the selecting state that names it.
fn dhcp_server(
    packet: &Packet<'_>,
    source: IpAddr,
    from: u16,
    payload: &[u8],
    own: &[Ipv4Addr],
) -> Option<LinkServer> {
    let message = dhcp::read(payload).ok()?;
    let identifier = message.options.server_identifier().and_then(Result::ok);
    match message.kind {
        Kind::Offer | Kind::Ack | Kind::Nak | Kind::ForceRenew if from == dhcp::SERVER_PORT => {
            Some(LinkServer {
                role: Role::DhcpServer,
                address: identifier.map_or(source, IpAddr::V4),
                evidence: Evidence::Sent(packet.source),
                lifetime: lease(&message),
            })
        }
        // A client in the selecting state: no address of its own yet
        // (`ciaddr` nought, RFC 2131 section 4.3.2), and the server it
        // chose named. A lease time in it is the client's wish, never the
        // server's word: the server's lifetime is unsaid.
        Kind::Request if message.client_address.is_unspecified() => {
            let chosen = identifier.filter(|chosen| !own.contains(chosen))?;
            Some(LinkServer {
                role: Role::DhcpServer,
                address: IpAddr::V4(chosen),
                evidence: Evidence::Named(packet.source),
                lifetime: Lifetime::Unsaid,
            })
        }
        _ => None,
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use atomos_dhcp::message::{Kind, Message};
    use atomos_dhcp::option;
    use atomos_hardware_address::HardwareAddress;
    use atomos_packet::checksum::{ipv4_pseudo_header, ipv6_pseudo_header};
    use atomos_packet::discovery::{self, Discovered, RouterAdvertisement};
    use atomos_packet::{ethernet, ipv4, ipv6, protocol, udp};

    use super::{Direction, Evidence, Lifetime, LinkServer, Role, server};
    use crate::decode::read;

    /// The rogue's card.
    pub(crate) const ROGUE: ethernet::Address = [0x02, 0, 0, 0, 0x66, 0x01];
    /// A client's card.
    pub(crate) const CLIENT: ethernet::Address = [0x02, 0, 0, 0, 0x10, 0x01];
    /// This machine's address on the network.
    pub(crate) const OWN: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 1);
    /// The rogue's address.
    pub(crate) const ROGUE_ADDRESS: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 66);

    /// A router's link-local address.
    pub(crate) fn link_local() -> Ipv6Addr {
        Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0xff, 0xfe00, 0x6601)
    }

    /// A frame from `from` of a router advertisement of `source` sent with
    /// `hop_limit`, its code `code`, its router lifetime `lifetime`, its
    /// options `options`, to all nodes; its checksum broken where `broken`.
    pub(crate) fn advertisement(
        source: Ipv6Addr,
        hop_limit: u8,
        code: u8,
        lifetime: u16,
        options: &[u8],
        broken: bool,
    ) -> Vec<u8> {
        let to = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1);
        let (header, body) = RouterAdvertisement {
            hop_limit: 64,
            flags: 0,
            router_lifetime: lifetime,
            reachable_time: 0,
            retransmission_timer: 0,
            options,
        }
        .write();
        let length = u32::try_from(8 + body.len()).expect("short");
        let mut header = atomos_packet::icmp::Header { code, ..header }.sealed_over(
            ipv6_pseudo_header(source, to, protocol::ICMPV6, length),
            &body,
        );
        if broken {
            header.checksum ^= 1;
        }
        let message = header.write(&body);
        let packet = ipv6::Header {
            version: ipv6::VERSION,
            traffic_class: 0,
            flow_label: 0,
            payload_length: u16::try_from(message.len()).expect("short"),
            next_header: protocol::ICMPV6,
            hop_limit,
            source,
            destination: to,
        }
        .write(&message);
        ethernet::write([0x33, 0x33, 0, 0, 0, 1], ROGUE, ethernet::IPV6, &packet)
    }

    /// A recursive DNS server option of `lifetime` seconds.
    pub(crate) fn servers_for(lifetime: u32) -> Vec<u8> {
        Discovered {
            kind: discovery::RECURSIVE_DNS_SERVERS,
            body: &[&[0, 0][..], &lifetime.to_be_bytes(), &link_local().octets()].concat(),
        }
        .write()
    }

    /// A frame from `card` at `source`, port `from` to `to`, carrying
    /// `message`, to `destination` -- the broadcast address, or a card's.
    pub(crate) fn dhcp(
        card: ethernet::Address,
        source: Ipv4Addr,
        (from, to): (u16, u16),
        destination: (ethernet::Address, Ipv4Addr),
        message: &Message,
    ) -> Vec<u8> {
        let data = message.bytes();
        let length = u16::try_from(8 + data.len()).expect("short");
        let datagram = udp::Header {
            source_port: from,
            destination_port: to,
            length,
            checksum: 0,
        }
        .sealed(
            ipv4_pseudo_header(source, destination.1, protocol::UDP, length),
            &data,
        )
        .write(&data);
        let packet = ipv4::Header {
            version: ipv4::VERSION,
            header_words: 5,
            type_of_service: 0,
            total_length: u16::try_from(20 + datagram.len()).expect("short"),
            identification: 1,
            fragment: 0,
            time_to_live: 64,
            protocol: protocol::UDP,
            checksum: 0,
            source,
            destination: destination.1,
        }
        .sealed(&[])
        .write(&[], &datagram);
        ethernet::write(destination.0, card, ethernet::IPV4, &packet)
    }

    /// A server's message of `kind` to the client, naming `identifier` as
    /// its server and a lease of `lease` seconds where given.
    pub(crate) fn answer(kind: Kind, identifier: Option<Ipv4Addr>, lease: Option<u32>) -> Message {
        let mut message = Message::new(kind, 7, HardwareAddress(CLIENT));
        message.your_address = Ipv4Addr::new(192, 168, 1, 50);
        if let Some(identifier) = identifier {
            message
                .options
                .insert(option::SERVER_IDENTIFIER, identifier.octets().to_vec());
        }
        if let Some(lease) = lease {
            message
                .options
                .insert(option::LEASE_TIME, lease.to_be_bytes().to_vec());
        }
        message
    }

    /// A client's request naming `chosen`, from `held` (nought while it
    /// selects).
    pub(crate) fn request(chosen: Option<Ipv4Addr>, held: Ipv4Addr) -> Message {
        let mut message = Message::new(Kind::Request, 7, HardwareAddress(CLIENT));
        message.client_address = held;
        message
            .options
            .insert(option::REQUESTED_ADDRESS, vec![192, 168, 1, 50]);
        if let Some(chosen) = chosen {
            message
                .options
                .insert(option::SERVER_IDENTIFIER, chosen.octets().to_vec());
        }
        message
    }

    /// The broadcast destination of a datagram.
    pub(crate) const BROADCAST: (ethernet::Address, Ipv4Addr) =
        (ethernet::BROADCAST, Ipv4Addr::BROADCAST);

    /// What `frame` says, arrived or sent, where this machine holds
    /// [`OWN`].
    fn said(frame: &[u8], direction: Direction) -> Option<LinkServer> {
        server(&read(frame, None), direction, &[OWN])
    }

    /// Verifies: REQ-IDS-39. Technique: partition, boundary. Oracle: RFC
    /// 4861 section 4.2 (the router lifetime) and section 6.1.2 (a host
    /// takes an advertisement sent on the link -- hop limit 255 -- from a
    /// link-local source, of code nought, whose checksum holds and whose
    /// options read); RFC 8106 section 5.1 (an option's lifetime);
    /// packet(7) (`PACKET_OUTGOING`, this machine's own).
    #[test]
    fn a_router_advertisement_a_host_takes_says_its_router_and_any_other_says_none() {
        let lan = link_local();
        let options = servers_for(3_600);
        let taken = advertisement(lan, 255, 0, 1_800, &options, false);
        assert_eq!(
            said(&taken, Direction::Arrived),
            Some(LinkServer {
                role: Role::Ipv6Router,
                address: IpAddr::V6(lan),
                evidence: Evidence::Sent(ROGUE),
                lifetime: Lifetime::Seconds(3_600),
            })
        );
        // This machine's own, whatever it says.
        assert_eq!(said(&taken, Direction::Sent), None);
        // Its router lifetime where no option lasts longer; for ever.
        let bare = advertisement(lan, 255, 0, 1_800, &[], false);
        assert_eq!(
            said(&bare, Direction::Arrived).map(|server| server.lifetime),
            Some(Lifetime::Seconds(1_800))
        );
        let ever = advertisement(lan, 255, 0, 0, &servers_for(discovery::INFINITE), false);
        assert_eq!(
            said(&ever, Direction::Arrived).map(|server| server.lifetime),
            Some(Lifetime::Infinite)
        );
        // What a host discards, or keeps nothing of.
        let global = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
        for discarded in [
            advertisement(lan, 254, 0, 1_800, &options, false),
            advertisement(global, 255, 0, 1_800, &options, false),
            advertisement(lan, 255, 1, 1_800, &options, false),
            advertisement(lan, 255, 0, 1_800, &options, true),
            advertisement(lan, 255, 0, 1_800, &[3, 0, 0, 0, 0, 0, 0, 0], false),
            advertisement(lan, 255, 0, 0, &[], false),
            advertisement(lan, 255, 0, 0, &servers_for(0), false),
        ] {
            assert_eq!(said(&discarded, Direction::Arrived), None);
        }
        // A frame too short to hold the advertisement's fixed part.
        let mut cut = advertisement(lan, 255, 0, 1_800, &[], false);
        cut.truncate(14 + 40 + 8);
        assert_eq!(said(&cut, Direction::Arrived), None);
        // The same message in IPv4's ICMP, which has no such type.
        let message = taken.get(14 + 40..).expect("its message");
        let packet = ipv4::Header {
            version: ipv4::VERSION,
            header_words: 5,
            type_of_service: 0,
            total_length: u16::try_from(20 + message.len()).expect("short"),
            identification: 1,
            fragment: 0,
            time_to_live: 255,
            protocol: protocol::ICMP,
            checksum: 0,
            source: ROGUE_ADDRESS,
            destination: Ipv4Addr::BROADCAST,
        }
        .sealed(&[])
        .write(&[], message);
        let four = ethernet::write(ethernet::BROADCAST, ROGUE, ethernet::IPV4, &packet);
        assert!(matches!(
            read(&four, None).transport,
            crate::decode::Transport::Icmp(icmp) if icmp.kind == discovery::ROUTER_ADVERTISEMENT
        ));
        assert_eq!(said(&four, Direction::Arrived), None);
    }

    /// Verifies: REQ-IDS-39. Technique: partition. Oracle: RFC 2131
    /// section 3.1 (a server answers from port 67 with its identifier,
    /// option 54, and a lease, option 51), section 4.1 (by broadcast or by
    /// unicast) and section 4.3.2 (a client selecting broadcasts its
    /// request naming the server it chose, its `ciaddr` nought, and
    /// section 3.5: a lease time in it is the client's suggestion); RFC
    /// 8415 section 7.3 (a `DHCPv6` server's Advertise goes to the client
    /// alone); packet(7) (`PACKET_OUTGOING`).
    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "a partition of every DHCP message kind, port and direction, one case each"
    )]
    fn a_dhcp_server_is_said_by_its_message_or_a_client_s_choice_and_this_machine_never() {
        let server_port = (67, 68);
        let offered = dhcp(
            ROGUE,
            ROGUE_ADDRESS,
            server_port,
            BROADCAST,
            &answer(Kind::Offer, Some(ROGUE_ADDRESS), Some(3_600)),
        );
        let rogue = LinkServer {
            role: Role::DhcpServer,
            address: IpAddr::V4(ROGUE_ADDRESS),
            evidence: Evidence::Sent(ROGUE),
            lifetime: Lifetime::Seconds(3_600),
        };
        assert_eq!(said(&offered, Direction::Arrived), Some(rogue));
        // By unicast to the client's card and address.
        let unicast = dhcp(
            ROGUE,
            ROGUE_ADDRESS,
            server_port,
            (CLIENT, Ipv4Addr::new(192, 168, 1, 50)),
            &answer(Kind::Ack, Some(ROGUE_ADDRESS), Some(3_600)),
        );
        assert_eq!(said(&unicast, Direction::Arrived), Some(rogue));
        // This machine's own answer, which it sends.
        let own = dhcp(
            [2, 0, 0, 0, 0, 1],
            OWN,
            server_port,
            BROADCAST,
            &answer(Kind::Offer, Some(OWN), Some(3_600)),
        );
        assert_eq!(said(&own, Direction::Sent), None);
        // A server known by its source where it names no identifier; one
        // whose message names no lease, or a lease for ever.
        let nameless = dhcp(
            ROGUE,
            ROGUE_ADDRESS,
            server_port,
            BROADCAST,
            &answer(Kind::Nak, None, None),
        );
        assert_eq!(
            said(&nameless, Direction::Arrived),
            Some(LinkServer {
                lifetime: Lifetime::Unsaid,
                ..rogue
            })
        );
        let ever = dhcp(
            ROGUE,
            ROGUE_ADDRESS,
            server_port,
            BROADCAST,
            &answer(Kind::Ack, Some(ROGUE_ADDRESS), Some(u32::MAX)),
        );
        assert_eq!(
            said(&ever, Direction::Arrived).map(|server| server.lifetime),
            Some(Lifetime::Infinite)
        );
        // A client selecting, naming another server; naming this machine.
        let chose = |chosen| {
            dhcp(
                CLIENT,
                Ipv4Addr::UNSPECIFIED,
                (68, 67),
                BROADCAST,
                &request(chosen, Ipv4Addr::UNSPECIFIED),
            )
        };
        assert_eq!(
            said(&chose(Some(ROGUE_ADDRESS)), Direction::Arrived),
            Some(LinkServer {
                evidence: Evidence::Named(CLIENT),
                lifetime: Lifetime::Unsaid,
                ..rogue
            })
        );
        // The lease time a client asks for is its wish, not the server's.
        let mut wish = request(Some(ROGUE_ADDRESS), Ipv4Addr::UNSPECIFIED);
        wish.options
            .insert(option::LEASE_TIME, u32::MAX.to_be_bytes().to_vec());
        let wished = dhcp(CLIENT, Ipv4Addr::UNSPECIFIED, (68, 67), BROADCAST, &wish);
        assert_eq!(
            said(&wished, Direction::Arrived).map(|server| server.lifetime),
            Some(Lifetime::Unsaid)
        );
        for nothing in [
            chose(Some(OWN)),
            // Rebooting or rebinding: no server named.
            chose(None),
            // Renewing: an address held already.
            dhcp(
                CLIENT,
                Ipv4Addr::new(192, 168, 1, 50),
                (68, 67),
                BROADCAST,
                &request(Some(ROGUE_ADDRESS), Ipv4Addr::new(192, 168, 1, 50)),
            ),
            // A client's discover, and a server's message from a client's
            // port.
            dhcp(
                CLIENT,
                Ipv4Addr::UNSPECIFIED,
                (68, 67),
                BROADCAST,
                &Message::new(Kind::Discover, 7, HardwareAddress(CLIENT)),
            ),
            dhcp(
                ROGUE,
                ROGUE_ADDRESS,
                (68, 67),
                BROADCAST,
                &answer(Kind::Offer, Some(ROGUE_ADDRESS), Some(60)),
            ),
        ] {
            assert_eq!(said(&nothing, Direction::Arrived), None);
        }
        // What is no DHCP message on its port; no IP at all.
        let mut garbage = offered.clone();
        garbage.truncate(14 + 20 + 8 + 10);
        assert_eq!(said(&garbage, Direction::Arrived), None);
        assert_eq!(said(&[0; 10], Direction::Arrived), None);
    }

    /// Verifies: REQ-IDS-39. Technique: example. Oracle: RFC 8415 section
    /// 7.3 and section 18.3.9: a `DHCPv6` server's Advertise goes from port
    /// 547 to the asking client's 546 alone -- what never reaches the
    /// router's port, the residue the switch's DHCPv6-Shield stops, is no
    /// server this decoder says, wherever it is heard.
    #[test]
    fn a_dhcpv6_advertise_is_no_server_said() {
        let to = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0x50);
        let data = [2, 0, 0, 7, 0, 1, 0, 0];
        let length = u16::try_from(8 + data.len()).expect("short");
        let datagram = udp::Header {
            source_port: 547,
            destination_port: 546,
            length,
            checksum: 0,
        }
        .sealed(
            ipv6_pseudo_header(link_local(), to, protocol::UDP, u32::from(length)),
            &data,
        )
        .write(&data);
        let packet = ipv6::Header {
            version: ipv6::VERSION,
            traffic_class: 0,
            flow_label: 0,
            payload_length: length,
            next_header: protocol::UDP,
            hop_limit: 255,
            source: link_local(),
            destination: to,
        }
        .write(&datagram);
        let frame = ethernet::write(CLIENT, ROGUE, ethernet::IPV6, &packet);
        assert_eq!(said(&frame, Direction::Arrived), None);
    }
}
