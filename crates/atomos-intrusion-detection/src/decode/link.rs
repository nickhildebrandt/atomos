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
//! **A partner is who the configuration names, never who a frame claims to
//! be.** A frame from the card of this machine's partner in a router pair
//! is the partner's only where the server it says is one of the addresses
//! the configuration gives that partner ([`Partner`]); the same card saying
//! any other address is a server of its own ([`Evidence::Partner`]), and
//! no frame adds an address to a partner's.
//!
//! **A `DHCPv4` server is known by the kind of its message, from whatever
//! port.** An offer, an acknowledgement, a refusal or a forced renewal on
//! DHCP's ports is a server's, whatever its source port says. A server
//! that answers only by unicast is found without asking: a client in the
//! selecting state broadcasts its DHCPREQUEST, which names the server it
//! chose by its identifier (option 54, RFC 2131 section 4.3.2). An
//! identifier of a partner's names the partner; one of this machine's own
//! is this machine's only where this machine was seen to make that offer
//! -- the same transaction, client and address ([`Offer`], RFC 2131
//! section 4.4.1) --, since a server that answers in this machine's name
//! is chosen by this machine's identifier ([`Evidence::Unoffered`]).
//!
//! **A fragmented `DHCPv4` answer, judged unjoined.** A client reading by a
//! UDP socket takes a datagram its kernel joined from fragments, though a
//! client reading by packet socket joins none; the first fragment of a
//! datagram carries its UDP ports (RFC 791 section 2.3), so a first
//! fragment to a client's port 68 or from a server's port 67 is a server
//! ([`Evidence::Fragmented`]), judged by those ports alone. A router
//! advertisement in fragments is none: a host drops it (RFC 6980 section
//! 5), and the joined datagram is never read here.
//!
//! **Lifetimes, of every option that carries one.** A router
//! advertisement's longest is its router lifetime and every option's that
//! `atomos_packet::discovery`'s one table gives one to; a DHCP server's, its
//! lease or the wait its IPv6-only preference imposes, the longer
//! ([`held`]). A lifetime only says how long the finding holds: an
//! advertisement a host takes is a router whatever its lifetimes, one of
//! nought among them -- a host still takes its hop limit, link MTU, flags
//! and options without a lifetime, such as a captive portal's (RFC 4861
//! section 4.2: the router lifetime concerns only the default route).
//!
//! **What reaches no port of the router, and is the switch's to stop.** A
//! switch carries a unicast frame to its destination's port alone. So a
//! router advertisement sent by unicast -- solicited, or to one victim's
//! hardware address -- and a `DHCPv6` server's answers, which go to the
//! asking client alone, never reach the router's port; asking for them would
//! need a link-local IPv6 address on a served network, which Q-570 rules
//! out. Nor do the `DHCPv4` answers a client takes without a broadcast
//! request naming their server (RFC 2131 section 4.1 says where a server
//! sends each): the acknowledgement of a Rapid Commit exchange (RFC 4039
//! section 3.1: a discovery answered by an acknowledgement, no request
//! between), sent by unicast to the client's card while its broadcast flag
//! is clear; the acknowledgement of a request that names no server (no
//! option 54, section 4.3.6) -- a rebinding client's, sent by unicast to the
//! address it holds whatever its flag, and a rebooting one's, to its card
//! while its flag is clear --; everything of a renewal, whose request goes
//! to the server by unicast (section 4.4.5); and a refusal to a client whose
//! flag is clear, which Kea 2.6 sends to the broadcast address in a frame to
//! the client's card alone (the Kea oracle test), where RFC 2131 names no
//! card. atomos's own client asks for Rapid Commit on the project's own
//! networks and clears the broadcast flag for its first two discoveries
//! (`atomos-dhcp`'s client), so its devices are among the clients such a
//! server takes unseen. What the watch hears of these is what goes to every
//! card: an offer, an acknowledgement or a refusal to a client that holds no
//! address yet and set the broadcast flag, and a refusal a server sends so.
//! An advertisement a host discards (RFC 4861 section 6.1.2: not sent on the
//! link, from no link-local address, of another code, its checksum or an
//! option broken) is no router to any host. Nor is a server told apart that
//! answers in this machine's name, by unicast, for an offer this machine
//! made: the client's request repeats what this machine offered, and this
//! machine answers it too. Only the switch's RA guard (RFC 6105),
//! DHCPv6-Shield (RFC 7610) and DHCP snooping stop these (the finding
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
use atomos_packet::{ethernet, icmp, protocol, udp};

use super::{Family, Ip, Packet, Transport};
use crate::network::Partner;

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
    /// client's request that names its server, a fragment read no further
    /// than its ports -- the server's own messages say how long, where they
    /// reach this machine.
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
    /// A client's broadcast request chose this machine's own identifier
    /// for an offer this machine was not seen to make -- another server
    /// answers in this machine's name --: the client's hardware address.
    Unoffered(ethernet::Address),
    /// It sent the first fragment of a datagram to a client's port or from
    /// a server's, read no further than its ports, from this hardware
    /// address.
    Fragmented(ethernet::Address),
    /// It sent the frame from the card of this machine's partner, this
    /// hardware address, with an address the configuration does not give
    /// the partner.
    Partner(ethernet::Address),
}

impl Evidence {
    /// Whether the server's own frame was heard, rather than a client's
    /// choice of it, which any device can forge.
    #[must_use]
    pub const fn heard(self) -> bool {
        matches!(self, Self::Sent(_) | Self::Fragmented(_) | Self::Partner(_))
    }

    /// The hardware address it names: the server's card where it was
    /// heard, else the client's that chose it.
    #[must_use]
    pub const fn hardware(self) -> ethernet::Address {
        match self {
            Self::Sent(card)
            | Self::Named(card)
            | Self::Unoffered(card)
            | Self::Fragmented(card)
            | Self::Partner(card) => card,
        }
    }
}

/// A server of the link that is not this machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct LinkServer {
    /// Its role.
    pub role: Role,
    /// The address the clients know it by: a router's source address, a
    /// DHCP server's identifier (its message's source where it names
    /// none, or where only a fragment was read).
    pub address: IpAddr,
    /// How it was seen.
    pub evidence: Evidence,
    /// How long the clients keep what it told them.
    pub lifetime: Lifetime,
}

/// An offer of this machine's own DHCP server, as a frame it sent says it:
/// what a selecting client's request repeats of it (RFC 2131 section
/// 4.4.1: the same transaction, and the offered address as the one it
/// asks for) beside its own card.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Offer {
    /// The transaction (`xid`).
    pub transaction: u32,
    /// The client's hardware address (`chaddr`).
    pub client: ethernet::Address,
    /// The address offered (`yiaddr`).
    pub address: Ipv4Addr,
}

/// What the frames of a network this machine serves are judged by.
#[derive(Clone, Copy)]
pub struct Judged<'a> {
    /// This machine's own IPv4 addresses on the network.
    pub own: &'a [Ipv4Addr],
    /// Its partners there, as the configuration names them.
    pub partners: &'a [Partner],
    /// Whether this machine was seen to make an offer.
    pub offered: &'a dyn Fn(&Offer) -> bool,
}

impl std::fmt::Debug for Judged<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Judged")
            .field("own", &self.own)
            .field("partners", &self.partners)
            .finish_non_exhaustive()
    }
}

/// The server of the link `packet` says that is not this machine, where it
/// says one: `direction` the way the frame came, `judged` what the
/// network's frames are judged by.
#[must_use]
pub fn server(
    packet: &Packet<'_>,
    direction: Direction,
    judged: &Judged<'_>,
) -> Option<LinkServer> {
    if direction == Direction::Sent {
        return None;
    }
    let ip = packet.ip?;
    let found = match packet.transport {
        Transport::Icmp(message) if message.kind == ROUTER_ADVERTISEMENT => router(packet, &ip)?,
        Transport::Udp(datagram)
            if on_dhcp_ports(datagram.source_port, datagram.destination_port) =>
        {
            dhcp_server(packet, ip.source, datagram.payload, judged)?
        }
        Transport::None => fragmented(packet, &ip)?,
        _ => return None,
    };
    partnered(packet.source, found, judged.partners)
}

/// The offer of this machine's own DHCP server `packet` carries, where it
/// is one this machine sent (`direction`) of an address (an offer of none
/// is no offer a client can take).
#[must_use]
pub fn offer(packet: &Packet<'_>, direction: Direction) -> Option<Offer> {
    let Transport::Udp(datagram) = packet.transport else {
        return None;
    };
    if direction != Direction::Sent
        || !on_dhcp_ports(datagram.source_port, datagram.destination_port)
    {
        return None;
    }
    let message = dhcp::read(datagram.payload).ok()?;
    (message.kind == Kind::Offer && !message.your_address.is_unspecified()).then_some(Offer {
        transaction: message.transaction,
        client: message.hardware.0,
        address: message.your_address,
    })
}

/// Whether a datagram from port `from` to port `to` is on DHCP's ports: a
/// server's or a client's, on either side.
fn on_dhcp_ports(from: u16, to: u16) -> bool {
    [from, to]
        .iter()
        .any(|port| [dhcp::SERVER_PORT, dhcp::CLIENT_PORT].contains(port))
}

/// `found`, sent from the card `card`, judged by this machine's
/// `partners`: none where the card is a partner's and the server one of
/// that partner's addresses; a server of its own where the card is a
/// partner's and the server not. A client's choice is judged by what it
/// names, never by the card it came from.
fn partnered(
    card: ethernet::Address,
    found: LinkServer,
    partners: &[Partner],
) -> Option<LinkServer> {
    let Some(partner) = partners.iter().find(|partner| partner.card == card) else {
        return Some(found);
    };
    if !found.evidence.heard() {
        return Some(found);
    }
    match found.address {
        IpAddr::V4(address) if partner.addresses.contains(&address) => None,
        _ => Some(LinkServer {
            evidence: Evidence::Partner(card),
            ..found
        }),
    }
}

/// The router `ip`, an `ICMPv6` message of a router advertisement's type,
/// says, where a host would take it as one (RFC 4861 section 6.1.2): its
/// hop limit 255 -- it was sent on this link --, its source link-local,
/// its code nought, its checksum holding and its options reading --
/// whatever its lifetimes, the longest of them its own.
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
    Some(LinkServer {
        role: Role::Ipv6Router,
        address: ip.source,
        evidence: Evidence::Sent(packet.source),
        lifetime: Lifetime::of(longest),
    })
}

/// The shortest time a client stops asking for an IPv4 address after an
/// IPv6-only preference, whatever the option says (`MIN_V6ONLY_WAIT`, RFC
/// 8925 section 3.4).
pub const LEAST_IPV6_ONLY_WAIT: u32 = 300;

/// How long what a DHCP message gives is kept, in one table by option: its
/// lease time (option 51), for which a client keeps its address and
/// every parameter the lease carries (RFC 2131 section 3.3), and its
/// IPv6-only preference (option 108), for which a client that asked for
/// it stops asking for IPv4 at all, no less than
/// [`LEAST_IPV6_ONLY_WAIT`] (RFC 8925 section 3.2) -- the longer; unsaid
/// where it names neither. No other option of the registry carries a time
/// of its own past the lease: the renewal and rebinding times (options 58
/// and 59) fall within it (RFC 2131 section 4.4.5).
#[must_use]
pub fn held(message: &dhcp::Message) -> Lifetime {
    let seconds = |code| {
        message
            .options
            .get(code)
            .and_then(|value| option::seconds(value).ok())
    };
    let lease = seconds(option::LEASE_TIME);
    let ipv6_only = seconds(option::IPV6_ONLY_PREFERRED).map(|wait| wait.max(LEAST_IPV6_ONLY_WAIT));
    lease.max(ipv6_only).map_or(Lifetime::Unsaid, Lifetime::of)
}

/// The `DHCPv4` server the message `payload` of a datagram from `source`
/// says, as `judged`: its own message, of a server's kind from whatever
/// port, or a client's request in the selecting state that names one that
/// is neither a partner's nor this machine's for an offer it made.
fn dhcp_server(
    packet: &Packet<'_>,
    source: IpAddr,
    payload: &[u8],
    judged: &Judged<'_>,
) -> Option<LinkServer> {
    let message = dhcp::read(payload).ok()?;
    let identifier = message.options.server_identifier().and_then(Result::ok);
    match message.kind {
        Kind::Offer | Kind::Ack | Kind::Nak | Kind::ForceRenew => Some(LinkServer {
            role: Role::DhcpServer,
            address: identifier.map_or(source, IpAddr::V4),
            evidence: Evidence::Sent(packet.source),
            lifetime: held(&message),
        }),
        // A client in the selecting state: no address of its own yet
        // (`ciaddr` nought, RFC 2131 section 4.3.2), and the server it
        // chose named. A lease time in it is the client's wish, never the
        // server's word: the server's lifetime is unsaid.
        // An identifier a partner's is the partner's, though this machine
        // holds it too -- the pair's virtual address, which either names
        // itself by --, since the partner's offers reach no port of this
        // machine's where they go by unicast.
        Kind::Request if message.client_address.is_unspecified() => {
            let chosen = identifier?;
            let evidence = if judged
                .partners
                .iter()
                .any(|partner| partner.addresses.contains(&chosen))
            {
                return None;
            } else if judged.own.contains(&chosen) {
                // The address it asks for, which a selecting client's
                // request must carry (RFC 2131 section 4.3.2, table 5):
                // without it, no offer of this machine's is the one.
                let offer = message
                    .options
                    .requested_address()
                    .and_then(Result::ok)
                    .map(|address| Offer {
                        transaction: message.transaction,
                        client: message.hardware.0,
                        address,
                    });
                if offer.is_some_and(|offer| (judged.offered)(&offer)) {
                    return None;
                }
                Evidence::Unoffered(packet.source)
            } else {
                Evidence::Named(packet.source)
            };
            Some(LinkServer {
                role: Role::DhcpServer,
                address: IpAddr::V4(chosen),
                evidence,
                lifetime: Lifetime::Unsaid,
            })
        }
        _ => None,
    }
}

/// The `DHCPv4` server the first fragment `ip` of a datagram says, where it
/// goes to a client's port or from a server's: read no further than its
/// UDP header, which the first fragment holds whole where a host would
/// join it (RFC 791 section 2.3: every fragment but the last carries a
/// multiple of eight bytes), unjoined.
fn fragmented(packet: &Packet<'_>, ip: &Ip<'_>) -> Option<LinkServer> {
    let fragment = ip.fragment?;
    if ip.family != Family::V4 || fragment.offset != 0 || fragment.protocol != protocol::UDP {
        return None;
    }
    let header = ip.payload.first_chunk::<{ udp::HEADER }>()?;
    let from = u16::from_be_bytes([header[0], header[1]]);
    let to = u16::from_be_bytes([header[2], header[3]]);
    (from == dhcp::SERVER_PORT || to == dhcp::CLIENT_PORT).then_some(LinkServer {
        role: Role::DhcpServer,
        address: ip.source,
        evidence: Evidence::Fragmented(packet.source),
        lifetime: Lifetime::Unsaid,
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use atomos_dhcp::message::{HardwareAddress, Kind, Message};
    use atomos_dhcp::option;
    use atomos_packet::checksum::{ipv4_pseudo_header, ipv6_pseudo_header};
    use atomos_packet::discovery::{self, Discovered, RouterAdvertisement};
    use atomos_packet::{ethernet, ipv4, ipv6, protocol, udp};

    use super::{
        Direction, Evidence, Judged, Lifetime, LinkServer, Offer, Role, held, offer, server,
    };
    use crate::decode::read;
    use crate::network::Partner;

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

    /// A frame from the rogue's card of a router advertisement of `source`
    /// sent with `hop_limit`, its code `code`, its router lifetime
    /// `lifetime`, its options `options`, to all nodes; its checksum broken
    /// where `broken`.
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

    /// The partner's card.
    pub(crate) const PARTNER_CARD: ethernet::Address = [0x02, 0, 0, 0, 0, 0x02];
    /// The partner's own address.
    pub(crate) const PARTNER_ADDRESS: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 2);
    /// The pair's virtual address, which the partner may name itself by.
    pub(crate) const VIRTUAL_ADDRESS: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 254);

    /// This machine's partner, as the configuration names it.
    pub(crate) fn partner() -> Partner {
        Partner {
            card: PARTNER_CARD,
            addresses: vec![PARTNER_ADDRESS, VIRTUAL_ADDRESS],
        }
    }

    /// The offer this machine made to [`CLIENT`] in transaction 7.
    pub(crate) const OFFERED: Offer = Offer {
        transaction: 7,
        client: CLIENT,
        address: Ipv4Addr::new(192, 168, 1, 50),
    };

    /// What `frame` says, arrived or sent, where this machine holds
    /// [`OWN`] and the pair's [`VIRTUAL_ADDRESS`], its partner is
    /// [`partner`] and it made [`OFFERED`] alone.
    fn said(frame: &[u8], direction: Direction) -> Option<LinkServer> {
        let partners = [partner()];
        let offered = |offer: &Offer| *offer == OFFERED;
        let judged = Judged {
            own: &[OWN, VIRTUAL_ADDRESS],
            partners: &partners,
            offered: &offered,
        };
        server(&read(frame, None), direction, &judged)
    }

    /// The rogue's DHCP server, heard from its card, its lease
    /// `lifetime`.
    fn rogue(lifetime: Lifetime) -> LinkServer {
        LinkServer {
            role: Role::DhcpServer,
            address: IpAddr::V4(ROGUE_ADDRESS),
            evidence: Evidence::Sent(ROGUE),
            lifetime,
        }
    }

    /// Verifies: REQ-IDS-39. Technique: partition, boundary. Oracle: RFC
    /// 4861 section 4.2 (the router lifetime, which concerns the default
    /// route alone) and section 6.1.2 (a host takes an advertisement sent
    /// on the link -- hop limit 255 -- from a link-local source, of code
    /// nought, whose checksum holds and whose options read, whatever its
    /// lifetimes); RFC 8106 section 5.1 and RFC 8781 section 4.1 (an
    /// option's lifetime); packet(7) (`PACKET_OUTGOING`, this machine's
    /// own). The way round (attack-r68-1): an advertisement whose every
    /// lifetime is nought, which a host takes all the same, is said.
    #[test]
    fn a_router_advertisement_a_host_takes_says_its_router_whatever_its_lifetimes() {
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
        // Its router lifetime where no option lasts longer; for ever; a
        // NAT64 prefix's scaled lifetime, longer than the router's.
        let lifetime_of =
            |frame: &[u8]| said(frame, Direction::Arrived).map(|found| found.lifetime);
        let bare = advertisement(lan, 255, 0, 1_800, &[], false);
        assert_eq!(lifetime_of(&bare), Some(Lifetime::Seconds(1_800)));
        let ever = advertisement(lan, 255, 0, 0, &servers_for(discovery::INFINITE), false);
        assert_eq!(lifetime_of(&ever), Some(Lifetime::Infinite));
        let prefix = Discovered {
            kind: discovery::PREF64,
            body: &[&(8_191_u16 << 3).to_be_bytes()[..], &[0x64; 12]].concat(),
        }
        .write();
        let nat64 = advertisement(lan, 255, 0, 1_800, &prefix, false);
        assert_eq!(lifetime_of(&nat64), Some(Lifetime::Seconds(65_528)));
        // Every lifetime nought: a router all the same, held for the
        // finding's least time (servers.rs), its lifetime nought.
        for nought in [
            advertisement(lan, 255, 0, 0, &[], false),
            advertisement(lan, 255, 0, 0, &servers_for(0), false),
            // A link MTU and a captive portal, which have no lifetime.
            advertisement(
                lan,
                255,
                0,
                0,
                &[
                    &[5, 1, 0, 0, 0, 0, 0x05, 0x00][..],
                    &[37, 1, b'h', b't', b't', b'p', b':', b'/'],
                ]
                .concat(),
                false,
            ),
        ] {
            assert_eq!(lifetime_of(&nought), Some(Lifetime::Seconds(0)));
        }
        // What a host discards.
        let global = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
        for discarded in [
            advertisement(lan, 254, 0, 1_800, &options, false),
            advertisement(global, 255, 0, 1_800, &options, false),
            advertisement(lan, 255, 1, 1_800, &options, false),
            advertisement(lan, 255, 0, 1_800, &options, true),
            advertisement(lan, 255, 0, 1_800, &[3, 0, 0, 0, 0, 0, 0, 0], false),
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
    /// section 3.1 (a server answers with its identifier, option 54, and a
    /// lease, option 51), section 4.1 (by broadcast or by unicast) and
    /// section 4.3.2 (a client selecting broadcasts its request naming the
    /// server it chose, its `ciaddr` nought, and section 3.5: a lease time
    /// in it is the client's suggestion); packet(7) (`PACKET_OUTGOING`).
    #[test]
    fn a_dhcp_server_is_said_by_its_message_or_a_client_s_choice_and_this_machine_never() {
        let server_port = (67, 68);
        let offered = dhcp(
            ROGUE,
            ROGUE_ADDRESS,
            server_port,
            BROADCAST,
            &answer(Kind::Offer, Some(ROGUE_ADDRESS), Some(3_600)),
        );
        assert_eq!(
            said(&offered, Direction::Arrived),
            Some(rogue(Lifetime::Seconds(3_600)))
        );
        // By unicast to the client's card and address.
        let unicast = dhcp(
            ROGUE,
            ROGUE_ADDRESS,
            server_port,
            (CLIENT, Ipv4Addr::new(192, 168, 1, 50)),
            &answer(Kind::Ack, Some(ROGUE_ADDRESS), Some(3_600)),
        );
        assert_eq!(
            said(&unicast, Direction::Arrived),
            Some(rogue(Lifetime::Seconds(3_600)))
        );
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
            Some(rogue(Lifetime::Unsaid))
        );
        let ever = dhcp(
            ROGUE,
            ROGUE_ADDRESS,
            server_port,
            BROADCAST,
            &answer(Kind::Ack, Some(ROGUE_ADDRESS), Some(u32::MAX)),
        );
        assert_eq!(
            said(&ever, Direction::Arrived).map(|found| found.lifetime),
            Some(Lifetime::Infinite)
        );
        // A client selecting, naming another server.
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
                ..rogue(Lifetime::Unsaid)
            })
        );
        // The lease time a client asks for is its wish, not the server's.
        let mut wish = request(Some(ROGUE_ADDRESS), Ipv4Addr::UNSPECIFIED);
        wish.options
            .insert(option::LEASE_TIME, u32::MAX.to_be_bytes().to_vec());
        let wished = dhcp(CLIENT, Ipv4Addr::UNSPECIFIED, (68, 67), BROADCAST, &wish);
        assert_eq!(
            said(&wished, Direction::Arrived).map(|found| found.lifetime),
            Some(Lifetime::Unsaid)
        );
        for nothing in [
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
            // A client's discover.
            dhcp(
                CLIENT,
                Ipv4Addr::UNSPECIFIED,
                (68, 67),
                BROADCAST,
                &Message::new(Kind::Discover, 7, HardwareAddress(CLIENT)),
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

    /// Verifies: REQ-IDS-39. Technique: partition. Oracle: RFC 2131
    /// section 3.1 (a server's messages are the offer, the acknowledgement
    /// and the refusal), RFC 3203 section 2.2 (a forced renewal is a
    /// server's) and section 4.1 of RFC 2131 (a client takes what reaches
    /// its port 68): the way round (item 4) -- a server's message sent
    /// from another port than 67 -- is a server all the same, known by its
    /// kind; a server's message to a server's port, and from the client's
    /// port, too; one on neither of DHCP's ports is no DHCP at all. Of
    /// these, a switched wire brings the router's port what goes to every
    /// card: an offer, an acknowledgement or a refusal to a client that
    /// holds no address and set the broadcast flag -- a Rapid Commit
    /// acknowledgement (RFC 4039 section 3.1) among them, said here as any
    /// --; an answer to the client's card alone -- a Rapid Commit
    /// acknowledgement to a client whose flag is clear, one to a client
    /// rebinding or renewing, and a refusal as Kea sends it to a client
    /// whose flag is clear -- never reaches it (the module's text; the Kea
    /// oracle test shows which of a real server's answers come).
    #[test]
    fn a_dhcp_server_s_message_is_known_by_its_kind_from_whatever_port() {
        for kind in [Kind::Offer, Kind::Ack, Kind::Nak, Kind::ForceRenew] {
            for ports in [(67, 68), (9_999, 68), (68, 68), (68, 67), (67, 9_999)] {
                let frame = dhcp(
                    ROGUE,
                    ROGUE_ADDRESS,
                    ports,
                    BROADCAST,
                    &answer(kind, Some(ROGUE_ADDRESS), Some(60)),
                );
                assert_eq!(
                    said(&frame, Direction::Arrived),
                    Some(rogue(Lifetime::Seconds(60))),
                    "{kind:?} {ports:?}"
                );
            }
            let elsewhere = dhcp(
                ROGUE,
                ROGUE_ADDRESS,
                (9_999, 9_998),
                BROADCAST,
                &answer(kind, Some(ROGUE_ADDRESS), Some(60)),
            );
            assert_eq!(said(&elsewhere, Direction::Arrived), None, "{kind:?}");
        }
        let mut rapid = answer(Kind::Ack, Some(ROGUE_ADDRESS), Some(60));
        rapid.options.insert(option::RAPID_COMMIT, Vec::new());
        let rapid = dhcp(ROGUE, ROGUE_ADDRESS, (67, 68), BROADCAST, &rapid);
        assert_eq!(
            said(&rapid, Direction::Arrived),
            Some(rogue(Lifetime::Seconds(60)))
        );
        // A client's message is no server's, from whatever port.
        for kind in [Kind::Discover, Kind::Decline, Kind::Release, Kind::Inform] {
            let frame = dhcp(
                ROGUE,
                ROGUE_ADDRESS,
                (67, 68),
                BROADCAST,
                &answer(kind, Some(ROGUE_ADDRESS), Some(60)),
            );
            assert_eq!(said(&frame, Direction::Arrived), None, "{kind:?}");
        }
    }

    /// Verifies: REQ-IDS-39. Technique: decision-table. Oracle: RFC 2131
    /// section 4.4.1 (a selecting client's request repeats the offer's
    /// transaction and asks for its `yiaddr`) and section 4.3.2: the way
    /// round (item 5) -- a neighbour that offers in this machine's name,
    /// its identifier this machine's own, by unicast -- is found by the
    /// client's request, which names this machine's identifier for an
    /// offer this machine was not seen to make, or without the address it
    /// asks for, which such a request must carry (table 5); a request that
    /// repeats an offer this machine made is its own, and one naming a
    /// partner's address the partner's, the pair's virtual address, which
    /// both hold, among them; an offer of no address is none.
    #[test]
    fn a_client_s_choice_of_this_machine_is_its_own_only_for_an_offer_it_made() {
        let chose = |identifier: Ipv4Addr, transaction: u32, requested: Option<[u8; 4]>| {
            let mut message = request(Some(identifier), Ipv4Addr::UNSPECIFIED);
            message.transaction = transaction;
            match requested {
                Some(requested) => message
                    .options
                    .insert(option::REQUESTED_ADDRESS, requested.to_vec()),
                None => {
                    message.options.remove(option::REQUESTED_ADDRESS);
                }
            }
            let frame = dhcp(CLIENT, Ipv4Addr::UNSPECIFIED, (68, 67), BROADCAST, &message);
            said(&frame, Direction::Arrived)
        };
        let made = Some([192, 168, 1, 50]);
        assert_eq!(chose(OWN, 7, made), None);
        let unoffered = Some(LinkServer {
            role: Role::DhcpServer,
            address: IpAddr::V4(OWN),
            evidence: Evidence::Unoffered(CLIENT),
            lifetime: Lifetime::Unsaid,
        });
        // Another transaction, another address, none asked for.
        assert_eq!(chose(OWN, 8, made), unoffered);
        assert_eq!(chose(OWN, 7, Some([192, 168, 1, 51])), unoffered);
        assert_eq!(chose(OWN, 7, None), unoffered);
        // The partner's own address, and the pair's virtual one, which
        // this machine holds too.
        assert_eq!(chose(PARTNER_ADDRESS, 9, made), None);
        assert_eq!(chose(VIRTUAL_ADDRESS, 9, made), None);
        // This machine's own offer, as the frame it sent says it; none of
        // an offer that came in, or of another kind.
        let own = |kind| {
            let mut message = answer(kind, Some(OWN), Some(600));
            message.your_address = Ipv4Addr::new(192, 168, 1, 50);
            dhcp([2, 0, 0, 0, 0, 1], OWN, (67, 68), BROADCAST, &message)
        };
        let sent = own(Kind::Offer);
        assert_eq!(offer(&read(&sent, None), Direction::Sent), Some(OFFERED));
        let mut nothing = answer(Kind::Offer, Some(OWN), Some(600));
        nothing.your_address = Ipv4Addr::UNSPECIFIED;
        let nothing = dhcp([2, 0, 0, 0, 0, 1], OWN, (67, 68), BROADCAST, &nothing);
        assert_eq!(offer(&read(&nothing, None), Direction::Sent), None);
        assert_eq!(offer(&read(&sent, None), Direction::Arrived), None);
        assert_eq!(offer(&read(&own(Kind::Ack), None), Direction::Sent), None);
        let advertised = advertisement(link_local(), 255, 0, 60, &[], false);
        assert_eq!(offer(&read(&advertised, None), Direction::Sent), None);
        let elsewhere = dhcp(
            [2, 0, 0, 0, 0, 1],
            OWN,
            (1_000, 1_001),
            BROADCAST,
            &answer(Kind::Offer, Some(OWN), Some(600)),
        );
        assert_eq!(offer(&read(&elsewhere, None), Direction::Sent), None);
        let mut cut = sent.clone();
        cut.truncate(14 + 20 + 8 + 10);
        assert_eq!(offer(&read(&cut, None), Direction::Sent), None);
        // What the frames are judged by, as a failure shows it: the
        // question whether an offer was made is a closure, left unnamed.
        let none = |_: &Offer| false;
        let judged = Judged {
            own: &[OWN],
            partners: &[],
            offered: &none,
        };
        assert_eq!(
            format!("{judged:?}"),
            "Judged { own: [192.168.1.1], partners: [], .. }"
        );
    }

    /// Verifies: REQ-IDS-39. Technique: decision-table. Oracle: decision
    /// 0128 (a router pair's partner serves the same network, by its own
    /// and the pair's virtual address) and the brief linkcontrolplane2's
    /// item 1: the way round -- a neighbour that sends from the partner's
    /// card -- is a server of its own wherever the address it says is not
    /// one the configuration gives the partner; the partner's own frames
    /// and a client's choice of a partner's address are none.
    #[test]
    fn a_partner_is_its_card_and_its_configured_addresses_and_its_card_alone_is_none() {
        let from_partner = |source: Ipv4Addr, identifier: Option<Ipv4Addr>| {
            let frame = dhcp(
                PARTNER_CARD,
                source,
                (67, 68),
                BROADCAST,
                &answer(Kind::Offer, identifier, Some(600)),
            );
            said(&frame, Direction::Arrived)
        };
        assert_eq!(from_partner(PARTNER_ADDRESS, Some(PARTNER_ADDRESS)), None);
        assert_eq!(from_partner(PARTNER_ADDRESS, Some(VIRTUAL_ADDRESS)), None);
        assert_eq!(from_partner(VIRTUAL_ADDRESS, None), None);
        let forged = Some(LinkServer {
            role: Role::DhcpServer,
            address: IpAddr::V4(ROGUE_ADDRESS),
            evidence: Evidence::Partner(PARTNER_CARD),
            lifetime: Lifetime::Seconds(600),
        });
        assert_eq!(from_partner(PARTNER_ADDRESS, Some(ROGUE_ADDRESS)), forged);
        assert_eq!(from_partner(ROGUE_ADDRESS, None), forged);
        // The partner's address from another card is another server.
        let elsewhere = dhcp(
            ROGUE,
            PARTNER_ADDRESS,
            (67, 68),
            BROADCAST,
            &answer(Kind::Offer, Some(PARTNER_ADDRESS), Some(600)),
        );
        assert_eq!(
            said(&elsewhere, Direction::Arrived).map(|found| found.evidence),
            Some(Evidence::Sent(ROGUE))
        );
        // A router advertisement from the partner's card: the partner is
        // no IPv6 router (Q-570).
        let mut advertised = advertisement(link_local(), 255, 0, 600, &[], false);
        advertised[6..12].copy_from_slice(&PARTNER_CARD);
        assert_eq!(
            said(&advertised, Direction::Arrived).map(|found| found.evidence),
            Some(Evidence::Partner(PARTNER_CARD))
        );
        // A client's request from the partner's card is judged by what it
        // names.
        let chosen = dhcp(
            PARTNER_CARD,
            Ipv4Addr::UNSPECIFIED,
            (68, 67),
            BROADCAST,
            &request(Some(ROGUE_ADDRESS), Ipv4Addr::UNSPECIFIED),
        );
        assert_eq!(
            said(&chosen, Direction::Arrived).map(|found| found.evidence),
            Some(Evidence::Named(PARTNER_CARD))
        );
        assert_eq!(Evidence::Named(CLIENT).hardware(), CLIENT);
        assert!(!Evidence::Unoffered(CLIENT).heard());
    }

    /// The first fragment's frame of `message` from the rogue's card at
    /// `source`, port `from` to `to`, its first `cut` bytes of UDP's header
    /// and data, more to follow; at `offset` units of eight instead where
    /// given.
    pub(crate) fn first_fragment(
        message: &Message,
        (from, to): (u16, u16),
        cut: usize,
        offset: u16,
    ) -> Vec<u8> {
        let whole = dhcp(ROGUE, ROGUE_ADDRESS, (from, to), BROADCAST, message);
        let datagram = whole.get(14 + 20..14 + 20 + cut).expect("its datagram");
        let packet = ipv4::Header {
            version: ipv4::VERSION,
            header_words: 5,
            type_of_service: 0,
            total_length: u16::try_from(20 + datagram.len()).expect("short"),
            identification: 3,
            fragment: ipv4::MORE_FRAGMENTS | offset,
            time_to_live: 64,
            protocol: protocol::UDP,
            checksum: 0,
            source: ROGUE_ADDRESS,
            destination: Ipv4Addr::BROADCAST,
        }
        .sealed(&[])
        .write(&[], datagram);
        ethernet::write(ethernet::BROADCAST, ROGUE, ethernet::IPV4, &packet)
    }

    /// Verifies: REQ-IDS-39. Technique: partition, boundary. Oracle: RFC
    /// 791 section 2.3 (the first fragment, at offset nought, carries the
    /// datagram's first bytes, a multiple of eight, and so UDP's header
    /// whole; RFC 768: the ports are its first four bytes) and RFC 6980
    /// section 5 (a fragmented router advertisement is dropped): the way
    /// round (item 3) -- an answer in fragments, which a client reading by
    /// a UDP socket joins -- is said by its first fragment's ports,
    /// unjoined; a later fragment, one of another protocol, one of IPv6
    /// and a first fragment too short for UDP's header are none.
    #[test]
    fn a_fragmented_dhcp_answer_is_said_by_its_first_fragment_s_ports() {
        let offered = answer(Kind::Offer, Some(ROGUE_ADDRESS), Some(600));
        let fragmented = Some(LinkServer {
            evidence: Evidence::Fragmented(ROGUE),
            ..rogue(Lifetime::Unsaid)
        });
        for ports in [(67, 68), (9_999, 68), (67, 9_999)] {
            assert_eq!(
                said(&first_fragment(&offered, ports, 16, 0), Direction::Arrived),
                fragmented,
                "{ports:?}"
            );
        }
        for none in [
            // A client's request, to the server's port.
            first_fragment(&offered, (68, 67), 16, 0),
            first_fragment(&offered, (9_999, 9_998), 16, 0),
            // A later fragment: no ports in it.
            first_fragment(&offered, (67, 68), 16, 2),
            // Fewer than UDP's eight bytes: no fragment a host joins.
            first_fragment(&offered, (67, 68), 7, 0),
        ] {
            assert_eq!(said(&none, Direction::Arrived), None);
        }
        // This machine's own, sent in fragments.
        assert_eq!(
            said(&first_fragment(&offered, (67, 68), 16, 0), Direction::Sent),
            None
        );
        // Of another protocol.
        let mut tcp = first_fragment(&offered, (67, 68), 16, 0);
        tcp[14 + 9] = protocol::TCP;
        tcp[14 + 10..14 + 12].copy_from_slice(&[0, 0]);
        let sum = atomos_packet::checksum::checksum(&tcp[14..14 + 20]);
        tcp[14 + 10..14 + 12].copy_from_slice(&sum.to_be_bytes());
        assert_eq!(said(&tcp, Direction::Arrived), None);
        // A router advertisement's first fragment, of IPv6.
        let advertised = advertisement(link_local(), 255, 0, 600, &servers_for(600), false);
        let message = advertised.get(14 + 40..).expect("its message");
        let mut body = vec![protocol::ICMPV6, 0, 0, 1, 0, 0, 0, 9];
        body.extend_from_slice(message.get(..16).expect("its first bytes"));
        let packet = ipv6::Header {
            version: ipv6::VERSION,
            traffic_class: 0,
            flow_label: 0,
            payload_length: u16::try_from(body.len()).expect("short"),
            next_header: ipv6::FRAGMENT,
            hop_limit: 255,
            source: link_local(),
            destination: Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1),
        }
        .write(&body);
        let frame = ethernet::write([0x33, 0x33, 0, 0, 0, 1], ROGUE, ethernet::IPV6, &packet);
        assert!(
            read(&frame, None)
                .ip
                .is_some_and(|ip| ip.fragment.is_some())
        );
        assert_eq!(said(&frame, Direction::Arrived), None);
    }

    /// Verifies: REQ-IDS-39. Technique: decision-table. Oracle: RFC 2131
    /// section 3.3 (a lease's time, all ones for ever) and RFC 8925
    /// sections 3.2 and 3.4 (an IPv6-only preference stops a client asking
    /// for IPv4 for its wait, no less than 300 seconds): a DHCP message
    /// holds for the longer of the two, unsaid where it names neither.
    #[test]
    fn a_dhcp_message_holds_for_its_lease_or_its_ipv6_only_wait_the_longer() {
        let with = |lease: Option<u32>, wait: Option<u32>| {
            let mut message = answer(Kind::Offer, Some(ROGUE_ADDRESS), lease);
            if let Some(wait) = wait {
                message
                    .options
                    .insert(option::IPV6_ONLY_PREFERRED, wait.to_be_bytes().to_vec());
            }
            held(&message)
        };
        assert_eq!(with(None, None), Lifetime::Unsaid);
        assert_eq!(with(Some(60), None), Lifetime::Seconds(60));
        assert_eq!(with(None, Some(1_800)), Lifetime::Seconds(1_800));
        assert_eq!(with(None, Some(0)), Lifetime::Seconds(300));
        assert_eq!(with(Some(60), Some(299)), Lifetime::Seconds(300));
        assert_eq!(with(Some(7_200), Some(1_800)), Lifetime::Seconds(7_200));
        assert_eq!(with(Some(u32::MAX), Some(300)), Lifetime::Infinite);
        // A wait that does not read is no wait.
        let mut broken = answer(Kind::Offer, Some(ROGUE_ADDRESS), Some(60));
        broken
            .options
            .insert(option::IPV6_ONLY_PREFERRED, vec![1, 2]);
        assert_eq!(held(&broken), Lifetime::Seconds(60));
    }

    /// Verifies: REQ-IDS-39. Technique: example. Oracle: RFC 8415 section
    /// 7.2 (a server's messages go from port 547 to a client's 546) and
    /// section 18.3.10 (the Advertise, sent to the asking client alone) --
    /// what never reaches the router's port, the residue the switch's
    /// DHCPv6-Shield stops, is no server this decoder says, wherever it is
    /// heard.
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
