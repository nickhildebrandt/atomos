// SPDX-License-Identifier: Apache-2.0

//! What crossed the wires of a run, looked through for plaintext (round 14's
//! security scan by default): every frame of the image's cards, captured by
//! QEMU from its first boot to its last round, and of them what the machine
//! said -- in the clear where it should not have. Exempt by protocol: DHCP,
//! DNS and NTP (decided.md, "What atomos exposes through the YAML is
//! encrypted by default"); and the link's discovery the reflector passes on,
//! multicast DNS and SSDP, which have no encrypted form (Q-492, decision
//! 0284) -- only toward the protocol's group or a peer on a network the
//! machine provides.

use std::collections::BTreeMap;
use std::net::Ipv4Addr;

use atomos_config::openings::{MDNS_PORT, REFLECTOR_SEARCH_PORT, SSDP_PORT};

/// Multicast DNS's group (RFC 6762 section 3).
const MDNS_GROUP: (Ipv4Addr, u16) = (Ipv4Addr::new(224, 0, 0, 251), MDNS_PORT);

/// SSDP's group (UDA 2.0 section 1.1.2), which the reflector's searches go
/// to from its search port.
const SSDP_GROUP: (Ipv4Addr, u16) = (Ipv4Addr::new(239, 255, 255, 250), SSDP_PORT);

/// A link the machine provides: its address there and the prefix.
pub(crate) type Link = (Ipv4Addr, u8);

/// The links the machine provides, as the networks file its image carries
/// says ([`atomos_config::expectations::wire::networks`]): each network it
/// is the provider of, by the address and prefix it has there. A network
/// it is a client of, or whose address it takes by DHCP or a session, is
/// none; so is a line that names no address as an image writes one.
pub(crate) fn provided(networks: &str) -> Vec<Link> {
    networks
        .lines()
        .filter_map(|line| {
            let mut fields = line.split('\t');
            let (_, Some("provider"), Some(written)) =
                (fields.next(), fields.next(), fields.next())
            else {
                return None;
            };
            let (address, prefix) = written.split_once('/')?;
            let prefix = prefix.parse().ok().filter(|prefix| *prefix <= 32)?;
            Some((address.parse().ok()?, prefix))
        })
        .collect()
}

/// Whether `peer` is on one of the `links`: within its prefix.
fn on_a_link(peer: Ipv4Addr, links: &[Link]) -> bool {
    links.iter().any(|(address, prefix)| {
        let mask = u32::MAX.checked_shl(32 - u32::from(*prefix)).unwrap_or(0);
        u32::from(peer) & mask == u32::from(*address) & mask
    })
}

/// How much of each frame QEMU keeps: the headers, and the first bytes of
/// what a frame carries -- enough to tell a TLS record, an SSH banner and an
/// HTTP status line apart.
pub(crate) const KEPT: usize = 128;

/// What captures hold of use: their IPv4 conversations' frames, and the
/// address each card says it has.
#[derive(Debug, Default)]
pub(crate) struct Capture {
    pub(crate) packets: Vec<Packet>,
    /// Each card's address, as ARP's sender says it: what a machine answers
    /// who has, and asks with.
    pub(crate) claimed: Vec<([u8; 6], Ipv4Addr)>,
}

/// One frame as the capture holds it, read as far as the analysis needs.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Packet {
    /// When it crossed, in seconds since 1970: the same clock for every
    /// card's capture, which a routed flow is told apart by.
    pub(crate) at: f64,
    /// The hardware address it came from.
    pub(crate) from_card: [u8; 6],
    pub(crate) protocol: Transport,
    pub(crate) source: (Ipv4Addr, u16),
    pub(crate) destination: (Ipv4Addr, u16),
    /// For TCP, whether it opens a conversation: SYN without ACK.
    pub(crate) opens: bool,
    /// Whether it crossed in a PPPoE session, whose address its source's is.
    pub(crate) in_session: bool,
    /// The first bytes of what it carries.
    pub(crate) payload: Vec<u8>,
}

/// A hardware address as QEMU and the plan write one: `52:54:00:a0:00:00`.
///
/// # Errors
///
/// One that is not six hexadecimal pairs.
pub(crate) fn hardware(written: &str) -> Result<[u8; 6], String> {
    let octets: Vec<u8> = written
        .split(':')
        .map(|pair| u8::from_str_radix(pair, 16))
        .collect::<Result<_, _>>()
        .map_err(|_| format!("{written:?} is no hardware address"))?;
    octets
        .try_into()
        .map_err(|_| format!("{written:?} is no hardware address"))
}

/// TCP or UDP.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Transport {
    Tcp,
    Udp,
}

/// The frames of a capture in pcap's format, into `into`: as far as they are
/// IPv4 over Ethernet -- tagged or not, or in a PPPoE session -- and ARP.
///
/// # Errors
///
/// A capture that is not pcap's: its first four bytes, or its link type.
pub(crate) fn read(capture: &[u8], into: &mut Capture) -> Result<(), String> {
    let header = capture
        .get(..24)
        .ok_or("a capture shorter than its header")?;
    let little = match header[..4] {
        [0xd4, 0xc3, 0xb2, 0xa1] => true,
        [0xa1, 0xb2, 0xc3, 0xd4] => false,
        _ => return Err("not a pcap capture".to_owned()),
    };
    let word = |bytes: &[u8]| {
        let bytes: [u8; 4] = bytes.try_into().unwrap_or_default();
        if little {
            u32::from_le_bytes(bytes)
        } else {
            u32::from_be_bytes(bytes)
        }
    };
    if word(&header[20..24]) != 1 {
        return Err("a capture of something other than Ethernet".to_owned());
    }
    let mut rest = &capture[24..];
    while rest.len() >= 16 {
        let (seconds, micros, kept) = (
            f64::from(word(&rest[..4])),
            f64::from(word(&rest[4..8])),
            word(&rest[8..12]) as usize,
        );
        let Some(frame) = rest.get(16..16 + kept) else {
            break;
        };
        if let Some(packet) = packet(seconds + micros / 1e6, frame) {
            into.packets.push(packet);
        } else if let Some(claim) = claimed(frame) {
            into.claimed.push(claim);
        }
        rest = &rest[16 + kept..];
    }
    Ok(())
}

/// The card and the address ARP's sender says it has, of an ARP frame.
fn claimed(frame: &[u8]) -> Option<([u8; 6], Ipv4Addr)> {
    let mut at = 12;
    if frame.get(12..14)? == [0x81, 0x00] {
        at = 16;
    }
    if frame.get(at..at + 2)? != [0x08, 0x06] {
        return None;
    }
    let arp = frame.get(at + 2..)?;
    let card: [u8; 6] = arp.get(8..14)?.try_into().ok()?;
    let address: [u8; 4] = arp.get(14..18)?.try_into().ok()?;
    Some((card, address.into()))
}

/// One Ethernet frame, where it carries IPv4 TCP or UDP.
fn packet(at: f64, frame: &[u8]) -> Option<Packet> {
    let from_card: [u8; 6] = frame.get(6..12)?.try_into().ok()?;
    let mut kind = u16::from_be_bytes(frame.get(12..14)?.try_into().ok()?);
    let mut at_ip = 14;
    // A VLAN's tag, and a PPPoE session's header and PPP's protocol.
    if kind == 0x8100 {
        kind = u16::from_be_bytes(frame.get(16..18)?.try_into().ok()?);
        at_ip = 18;
    }
    let in_session = kind == 0x8864;
    if in_session {
        let ppp = u16::from_be_bytes(frame.get(at_ip + 6..at_ip + 8)?.try_into().ok()?);
        if ppp != 0x0021 {
            return None;
        }
        at_ip += 8;
    } else if kind != 0x0800 {
        return None;
    }
    let ip = frame.get(at_ip..)?;
    let header = usize::from(ip.first()? & 0x0f) * 4;
    let total = usize::from(u16::from_be_bytes(ip.get(2..4)?.try_into().ok()?));
    let protocol = match ip.get(9)? {
        6 => Transport::Tcp,
        17 => Transport::Udp,
        _ => return None,
    };
    let source = Ipv4Addr::new(ip[12], ip[13], ip[14], ip[15]);
    let destination = Ipv4Addr::new(ip[16], ip[17], ip[18], ip[19]);
    let segment = ip.get(header..)?;
    let ports = (
        u16::from_be_bytes(segment.get(..2)?.try_into().ok()?),
        u16::from_be_bytes(segment.get(2..4)?.try_into().ok()?),
    );
    let (opens, carried, after) = match protocol {
        Transport::Tcp => {
            let offset = usize::from(segment.get(12)? >> 4) * 4;
            let flags = segment.get(13)?;
            let opens = flags & 0x02 != 0 && flags & 0x10 == 0;
            (opens, total.checked_sub(header + offset)?, offset)
        }
        Transport::Udp => (false, total.checked_sub(header + 8)?, 8),
    };
    let payload = segment.get(after..).unwrap_or_default();
    Some(Packet {
        at,
        from_card,
        protocol,
        source: (source, ports.0),
        destination: (destination, ports.1),
        opens,
        in_session,
        payload: payload[..payload.len().min(carried)].to_vec(),
    })
}

/// How long before a flow out of the machine a frame of the same flow may
/// have come into it on another wire, for the flow to be routed rather than
/// the machine's own.
const ROUTED_WITHIN: f64 = 2.0;

/// What the machine said in the clear where it should not have, in
/// `capture` -- every frame of every card of its, `machine` their hardware
/// addresses, `links` the networks it provides ([`provided`]): a line each,
/// the same said once.
///
/// The machine's conversations are those one end of which is its own
/// address -- what it says it has, to ARP, or in a PPPoE session -- and not
/// those it only forwards between two others. What it answers on its own
/// ports is held to what each is: SSH on 22, TLS on 80 and 443; the
/// resolver, DHCP and the clock are exempt by protocol, and an operator's own
/// port opened as it is speaks the operator's protocol. What
/// it opens itself is TLS or SSH, or DNS, DHCP and NTP; a `WireGuard`
/// datagram is that. What it masquerades -- a client's, through it, from the
/// client's port -- is the client's.
pub(crate) fn findings(capture: &Capture, machine: &[[u8; 6]], links: &[Link]) -> Vec<String> {
    let ours = |packet: &Packet| machine.contains(&packet.from_card);
    let mut own: Vec<Ipv4Addr> = capture
        .claimed
        .iter()
        .filter(|(card, _)| machine.contains(card))
        .map(|(_, address)| *address)
        .chain(
            capture
                .packets
                .iter()
                .filter(|packet| packet.in_session && ours(packet))
                .map(|packet| packet.source.0),
        )
        .collect();
    own.sort_unstable();
    own.dedup();
    // Each conversation, by its two ends, with who opened it and what the
    // machine's end said first.
    let mut flows: BTreeMap<Flow, Conversation> = BTreeMap::new();
    for packet in &capture.packets {
        let ends = if packet.source <= packet.destination {
            (packet.source, packet.destination)
        } else {
            (packet.destination, packet.source)
        };
        let flow = flows
            .entry((packet.protocol, ends))
            .or_insert_with(|| Conversation {
                opened_by: packet.source,
                opened_at: packet.at,
                first_said: None,
            });
        if packet.opens {
            flow.opened_by = packet.source;
            flow.opened_at = packet.at;
        }
        if ours(packet)
            && own.contains(&packet.source.0)
            && !packet.payload.is_empty()
            && flow.first_said.is_none()
        {
            flow.first_said = Some((packet.source, packet.payload.clone()));
        }
    }
    let mut out: Vec<String> = Vec::new();
    for ((protocol, ends), flow) in &flows {
        let Some((end, said)) = &flow.first_said else {
            continue;
        };
        let peer = if *end == ends.0 { ends.1 } else { ends.0 };
        let answering = *end != flow.opened_by;
        if !answering && masqueraded(&capture.packets, *protocol, (*end, peer), flow, &ours) {
            continue;
        }
        if let Some(why) = judged(*protocol, answering, (*end, peer), said, links)
            && !out.contains(&why)
        {
            out.push(why);
        }
    }
    out
}

/// A conversation's protocol and its two ends, the lower first.
type Flow = (Transport, ((Ipv4Addr, u16), (Ipv4Addr, u16)));

/// What a capture says of one conversation.
struct Conversation {
    /// The end that opened it: the first to send.
    opened_by: (Ipv4Addr, u16),
    opened_at: f64,
    /// What the machine's end said first, and which end that is.
    first_said: Option<((Ipv4Addr, u16), Vec<u8>)>,
}

/// Whether a conversation the machine opened from `from` to `to` is a
/// client's it masquerades: the same destination asked from the same port by
/// somebody else's card, a moment before -- masquerading keeps a client's
/// port where it is free.
fn masqueraded(
    packets: &[Packet],
    protocol: Transport,
    (from, to): ((Ipv4Addr, u16), (Ipv4Addr, u16)),
    flow: &Conversation,
    ours: &impl Fn(&Packet) -> bool,
) -> bool {
    packets.iter().any(|packet| {
        !ours(packet)
            && packet.protocol == protocol
            && packet.destination == to
            && packet.source.1 == from.1
            && (flow.opened_at - packet.at).abs() <= ROUTED_WITHIN
    })
}

/// Whether a datagram from the machine's port `ours` to `peer` is the
/// link's discovery the reflector passes on: from multicast DNS's port to
/// its group, from SSDP's or the reflector's search port to SSDP's, or from
/// any of the three to a peer on one of the `links` the machine provides --
/// an answer to an asker, a question to a host it reaches. The same ports
/// toward anywhere else are judged as any datagram is.
fn discovery(ours: u16, peer: (Ipv4Addr, u16), links: &[Link]) -> bool {
    let group = match ours {
        MDNS_PORT => MDNS_GROUP,
        SSDP_PORT | REFLECTOR_SEARCH_PORT => SSDP_GROUP,
        _ => return false,
    };
    peer == group || on_a_link(peer.0, links)
}

/// Why what the machine said first in a conversation, at `end` to `peer`,
/// is plaintext it should not have sent -- `answering` where the other end
/// opened it -- or nothing.
fn judged(
    protocol: Transport,
    answering: bool,
    (end, peer): ((Ipv4Addr, u16), (Ipv4Addr, u16)),
    said: &[u8],
    links: &[Link],
) -> Option<String> {
    // A TLS record of any kind: a handshake, an alert -- a server refusing
    // what an auditor offers it says so in one -- a change of cipher spec,
    // or application data.
    let tls = said.len() >= 2 && (0x14..=0x17).contains(&said[0]) && said[1] == 0x03;
    let ssh = said.starts_with(b"SSH-");
    let wireguard = said.len() >= 4 && (1..=4).contains(&said[0]) && said[1..4] == [0, 0, 0];
    let first_line = || {
        let line: String = said
            .iter()
            .take_while(|byte| **byte != b'\r' && **byte != b'\n')
            .take(40)
            .map(|byte| {
                if byte.is_ascii_graphic() || *byte == b' ' {
                    char::from(*byte)
                } else {
                    '.'
                }
            })
            .collect();
        line
    };
    let (word, ours, theirs) = match protocol {
        Transport::Tcp => ("tcp", end.1, peer.1),
        Transport::Udp => ("udp", end.1, peer.1),
    };
    let exempt = |port: u16| matches!(port, 53 | 67 | 68 | 123);
    let fine = match (protocol, answering) {
        (Transport::Tcp, true) => match ours {
            22 => ssh,
            // HTTP's ports, which nothing of atomos's answers on but over TLS.
            80 | 443 => tls,
            // The resolver over TCP, exempt by protocol; and every other port,
            // in its own protocol, which the claims of the module that opened
            // it hold to TLS where it is to speak it.
            _ => true,
        },
        (Transport::Tcp, false) => tls || ssh || theirs == 53,
        (Transport::Udp, _) => {
            exempt(ours) || exempt(theirs) || wireguard || discovery(ours, peer, links)
        }
    };
    (!fine).then(|| {
        if answering {
            format!(
                "{word}/{ours} answered {} in the clear: {}",
                peer.0,
                first_line()
            )
        } else {
            format!(
                "{word}/{theirs} at {} asked in the clear: {}",
                peer.0,
                first_line()
            )
        }
    })
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::{Capture, Transport, findings, provided, read};

    const MACHINE: [u8; 6] = [0x52, 0x54, 0x00, 0xa0, 0x00, 0x00];
    const CLIENT: [u8; 6] = [0x52, 0x54, 0x00, 0xa1, 0x00, 0x00];
    const OFFICE: [u8; 4] = [192, 168, 10, 1];
    const LAPTOP: [u8; 4] = [192, 168, 10, 131];
    const UPLINK: [u8; 4] = [198, 18, 0, 10];
    const WORLD: [u8; 4] = [203, 0, 113, 80];

    /// An Ethernet frame from `card`, of IPv4 `transport` from `from` to
    /// `to` -- opening a TCP conversation where `opens` -- carrying
    /// `payload`.
    fn frame(
        card: [u8; 6],
        transport: Transport,
        (from, to): (([u8; 4], u16), ([u8; 4], u16)),
        opens: bool,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut segment = Vec::new();
        segment.extend(from.1.to_be_bytes());
        segment.extend(to.1.to_be_bytes());
        match transport {
            Transport::Tcp => {
                segment.extend([0; 8]);
                segment.push(5 << 4);
                segment.push(if opens { 0x02 } else { 0x18 });
                segment.extend([0; 6]);
            }
            Transport::Udp => {
                let length = u16::try_from(8 + payload.len()).expect("small");
                segment.extend(length.to_be_bytes());
                segment.extend([0, 0]);
            }
        }
        segment.extend(payload);
        let total = u16::try_from(20 + segment.len()).expect("small");
        let mut ip = vec![0x45, 0];
        ip.extend(total.to_be_bytes());
        ip.extend([0, 0, 0, 0, 64]);
        ip.push(match transport {
            Transport::Tcp => 6,
            Transport::Udp => 17,
        });
        ip.extend([0, 0]);
        ip.extend(from.0);
        ip.extend(to.0);
        ip.extend(segment);
        let mut out = vec![0x52, 0x54, 0x00, 0xff, 0xff, 0xff];
        out.extend(card);
        out.extend([0x08, 0x00]);
        out.extend(ip);
        out
    }

    /// `frames` as QEMU's `filter-dump` writes them, a second apart.
    fn capture(frames: &[Vec<u8>]) -> Vec<u8> {
        let mut out = vec![
            0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 128, 0, 0, 0, 1, 0, 0, 0,
        ];
        for (second, frame) in (0u32..).zip(frames) {
            let length = u32::try_from(frame.len()).expect("small");
            out.extend(second.to_le_bytes());
            out.extend(0u32.to_le_bytes());
            out.extend(length.to_le_bytes());
            out.extend(length.to_le_bytes());
            out.extend(frame);
        }
        out
    }

    /// An ARP reply from `card`, which says it has `address`.
    fn arp(card: [u8; 6], address: [u8; 4]) -> Vec<u8> {
        let mut out = vec![0x52, 0x54, 0x00, 0xff, 0xff, 0xff];
        out.extend(card);
        out.extend([0x08, 0x06, 0x00, 0x01, 0x08, 0x00, 6, 4, 0x00, 0x02]);
        out.extend(card);
        out.extend(address);
        out.extend([0; 10]);
        out
    }

    /// What `frames` say the machine said in the clear: the machine having
    /// said, to ARP, that the office's address and the uplink's are its, and
    /// providing the office's network, 192.168.10.0/24, alone -- the uplink
    /// it is a client of.
    fn found(frames: &[Vec<u8>]) -> Vec<String> {
        let mut all = vec![arp(MACHINE, OFFICE), arp(MACHINE, UPLINK)];
        all.extend(frames.iter().cloned());
        let mut captured = Capture::default();
        read(&capture(&all), &mut captured).expect("read");
        findings(&captured, &[MACHINE], &[(Ipv4Addr::from(OFFICE), 24)])
    }

    #[test]
    fn a_frame_is_read_tagged_untagged_or_in_a_session_and_anything_else_is_passed_by() {
        let plain = frame(
            CLIENT,
            Transport::Tcp,
            ((LAPTOP, 40000), (OFFICE, 443)),
            true,
            b"",
        );
        let mut tagged = plain[..12].to_vec();
        tagged.extend([0x81, 0x00, 0x00, 0x0a]);
        tagged.extend(&plain[12..]);
        let mut session = plain[..12].to_vec();
        session.extend([0x88, 0x64, 0x11, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x21]);
        session.extend(&plain[14..]);
        let mut captured = Capture::default();
        read(
            &capture(&[plain, tagged, session, arp(MACHINE, OFFICE)]),
            &mut captured,
        )
        .expect("read");
        let packets = &captured.packets;
        assert_eq!(packets.len(), 3, "{packets:?}");
        for packet in packets {
            assert_eq!(packet.source, (LAPTOP.into(), 40000));
            assert_eq!(packet.destination, (OFFICE.into(), 443));
            assert!(packet.opens);
        }
        assert_eq!(
            packets
                .iter()
                .map(|packet| packet.in_session)
                .collect::<Vec<_>>(),
            [false, false, true]
        );
        assert!(
            (packets[2].at - 2.0).abs() < 1e-9,
            "when it crossed: {:?}",
            packets[2].at
        );
        assert_eq!(captured.claimed, [(MACHINE, OFFICE.into())], "ARP's sender");
        assert!(read(b"not a capture of anything at all", &mut captured).is_err());
    }

    #[test]
    fn what_the_machine_answers_is_held_to_what_its_port_is() {
        let answered = |port: u16, said: &[u8]| {
            found(&[
                frame(
                    CLIENT,
                    Transport::Tcp,
                    ((LAPTOP, 40000), (OFFICE, port)),
                    true,
                    b"",
                ),
                frame(
                    MACHINE,
                    Transport::Tcp,
                    ((OFFICE, port), (LAPTOP, 40000)),
                    false,
                    said,
                ),
            ])
        };
        assert_eq!(
            answered(443, &[0x16, 0x03, 0x03, 0x00, 0x7a]),
            Vec::<String>::new()
        );
        // A refusal, as a server answers an auditor's offer of TLS 1.0.
        assert_eq!(
            answered(443, &[0x15, 0x03, 0x01, 0x00, 0x02, 0x02, 0x46]),
            Vec::<String>::new()
        );
        assert_eq!(answered(22, b"SSH-2.0-OpenSSH_10.0"), Vec::<String>::new());
        assert_eq!(
            answered(5201, b"N"),
            Vec::<String>::new(),
            "a port of a service's own, in its own protocol"
        );
        assert_eq!(
            answered(80, b"HTTP/1.1 308 Permanent Redirect\r\n"),
            ["tcp/80 answered 192.168.10.131 in the clear: HTTP/1.1 308 Permanent Redirect"]
        );
        assert_eq!(
            answered(80, b"HTTP/1.1 200 OK\r\nServer: x\r\n"),
            ["tcp/80 answered 192.168.10.131 in the clear: HTTP/1.1 200 OK"]
        );
        assert_eq!(
            answered(443, b"HTTP/1.1 400 Bad Request\r\n"),
            ["tcp/443 answered 192.168.10.131 in the clear: HTTP/1.1 400 Bad Request"]
        );
        assert_eq!(answered(22, b"hello\n").len(), 1);
    }

    #[test]
    fn what_the_machine_asks_is_encrypted_and_what_it_routes_is_its_client_s() {
        let asked = |said: &[u8]| {
            found(&[
                frame(
                    MACHINE,
                    Transport::Tcp,
                    ((UPLINK, 51000), (WORLD, 80)),
                    true,
                    b"",
                ),
                frame(
                    MACHINE,
                    Transport::Tcp,
                    ((UPLINK, 51000), (WORLD, 80)),
                    false,
                    said,
                ),
            ])
        };
        assert_eq!(asked(&[0x16, 0x03, 0x01, 0x02, 0x00]), Vec::<String>::new());
        assert_eq!(
            asked(b"GET /update HTTP/1.1\r\n"),
            ["tcp/80 at 203.0.113.80 asked in the clear: GET /update HTTP/1.1"]
        );
        // A laptop's request, masqueraded out of the uplink from the port it
        // asked from: the laptop's, not the machine's.
        assert_eq!(
            found(&[
                frame(
                    CLIENT,
                    Transport::Tcp,
                    ((LAPTOP, 40000), (WORLD, 80)),
                    true,
                    b"",
                ),
                frame(
                    MACHINE,
                    Transport::Tcp,
                    ((UPLINK, 40000), (WORLD, 80)),
                    true,
                    b"",
                ),
                frame(
                    MACHINE,
                    Transport::Tcp,
                    ((UPLINK, 40000), (WORLD, 80)),
                    false,
                    b"GET / HTTP/1.1\r\n",
                ),
            ]),
            Vec::<String>::new()
        );
    }

    #[test]
    fn what_the_machine_only_forwards_between_two_others_is_theirs() {
        // A laptop's page from a host on another network, routed as it is,
        // and the host's answer, which the machine passes on: neither end is the
        // machine's. And the inside half of what it masquerades: a page from
        // the world, handed on to the laptop.
        const DMZ: [u8; 4] = [172, 16, 20, 5];
        const HOST: [u8; 6] = [0x52, 0x54, 0x00, 0xa1, 0x00, 0x02];
        assert_eq!(
            found(&[
                frame(
                    CLIENT,
                    Transport::Tcp,
                    ((LAPTOP, 40000), (DMZ, 80)),
                    true,
                    b""
                ),
                frame(
                    MACHINE,
                    Transport::Tcp,
                    ((LAPTOP, 40000), (DMZ, 80)),
                    true,
                    b""
                ),
                frame(
                    HOST,
                    Transport::Tcp,
                    ((DMZ, 80), (LAPTOP, 40000)),
                    false,
                    b"HTTP/1.1 200 OK\r\n"
                ),
                frame(
                    MACHINE,
                    Transport::Tcp,
                    ((DMZ, 80), (LAPTOP, 40000)),
                    false,
                    b"HTTP/1.1 200 OK\r\n"
                ),
                frame(
                    MACHINE,
                    Transport::Tcp,
                    ((WORLD, 80), (LAPTOP, 40001)),
                    false,
                    b"HTTP/1.1 200 OK\r\n"
                ),
            ]),
            Vec::<String>::new()
        );
    }

    #[test]
    fn of_udp_names_addresses_and_time_are_exempt_and_a_tunnel_s_datagram_is_one() {
        let sent = |to: u16, said: &[u8]| {
            found(&[frame(
                MACHINE,
                Transport::Udp,
                ((UPLINK, 41000), (WORLD, to)),
                false,
                said,
            )])
        };
        assert_eq!(sent(53, b"\x12\x34\x01\x00"), Vec::<String>::new());
        assert_eq!(sent(123, b"\x23\x00\x00\x00"), Vec::<String>::new());
        assert_eq!(
            sent(51820, &[1, 0, 0, 0, 9, 9]),
            Vec::<String>::new(),
            "WireGuard"
        );
        assert_eq!(
            sent(5353, b"\x00\x00\x84\x00"),
            ["udp/5353 at 203.0.113.80 asked in the clear: ...."]
        );
    }

    #[test]
    fn the_reflector_s_discovery_is_exempt_toward_its_group_and_its_links_alone() {
        // Technique: equivalence partitioning of a datagram the machine
        // sends from multicast DNS's, SSDP's or the reflector's search port
        // by its peer -- the protocol's group, a peer on a network the
        // machine provides, a peer on a network it is only a client of, a
        // peer beyond its links -- and of a port that is none of the three.
        // Oracle: decided.md's exemption by protocol with the coordinator's
        // reading of 2026-12-22 beside it (decision 0284): discovery has no
        // encrypted form, and is exempt only toward the protocol's group or
        // a peer on a link the machine provides.
        const MDNS_GROUP: [u8; 4] = [224, 0, 0, 251];
        const SSDP: [u8; 4] = [239, 255, 255, 250];
        const BEYOND: [u8; 4] = [192, 0, 2, 7];
        const UPSTREAM: [u8; 4] = [198, 18, 0, 20];
        // A datagram's port, its peer, what it says, and what is said of it.
        type Case<'a> = (u16, ([u8; 4], u16), &'a [u8], &'a str);
        let sent = |from: u16, to: ([u8; 4], u16), said: &[u8]| {
            found(&[frame(
                MACHINE,
                Transport::Udp,
                ((OFFICE, from), to),
                false,
                said,
            )])
        };
        let held: [Case<'_>; 6] = [
            (
                5353,
                (MDNS_GROUP, 5353),
                b"\x00\x00\x84\x00",
                "an announcement passed on",
            ),
            (
                5353,
                (LAPTOP, 41000),
                b"\x12\x34\x84\x00",
                "a legacy question answered",
            ),
            (
                1900,
                (SSDP, 1900),
                b"NOTIFY * HTTP/1.1\r\n",
                "an SSDP announcement",
            ),
            (
                1900,
                (LAPTOP, 58315),
                b"HTTP/1.1 200 OK\r\n",
                "an answer to its asker",
            ),
            (
                61_900,
                (SSDP, 1900),
                b"M-SEARCH * HTTP/1.1\r\n",
                "a search to the group",
            ),
            (
                61_900,
                (LAPTOP, 1900),
                b"M-SEARCH * HTTP/1.1\r\n",
                "a search to a host it reaches",
            ),
        ];
        for (from, to, said, what) in held {
            assert_eq!(sent(from, to, said), Vec::<String>::new(), "{what}");
        }
        let judged: [Case<'_>; 6] = [
            (
                5353,
                (SSDP, 1900),
                b"\x00\x00\x84\x00",
                "udp/1900 at 239.255.255.250 asked in the clear: ....",
            ),
            (
                5353,
                (BEYOND, 5353),
                b"\x00\x00\x84\x00",
                "udp/5353 at 192.0.2.7 asked in the clear: ....",
            ),
            (
                1900,
                (WORLD, 58315),
                b"HTTP/1.1 200 OK\r\n",
                "udp/58315 at 203.0.113.80 asked in the clear: HTTP/1.1 200 OK",
            ),
            (
                61_900,
                (BEYOND, 1900),
                b"M-SEARCH * HTTP/1.1\r\n",
                "udp/1900 at 192.0.2.7 asked in the clear: M-SEARCH * HTTP/1.1",
            ),
            (
                61_900,
                (UPSTREAM, 1900),
                b"M-SEARCH * HTTP/1.1\r\n",
                "udp/1900 at 198.18.0.20 asked in the clear: M-SEARCH * HTTP/1.1",
            ),
            (
                41000,
                (SSDP, 1900),
                b"M-SEARCH * HTTP/1.1\r\n",
                "udp/1900 at 239.255.255.250 asked in the clear: M-SEARCH * HTTP/1.1",
            ),
        ];
        for (from, to, said, why) in judged {
            assert_eq!(sent(from, to, said), [why], "from {from} to {to:?}");
        }
    }

    #[test]
    fn a_responder_answering_an_asker_beyond_the_machine_s_links_is_judged() {
        // Technique: error guessing, the review's case -- a responder on the
        // machine's multicast DNS port answering, in the clear, a unicast
        // query that came from the internet through its uplink. Oracle: the
        // exemption reaches no further than the links the machine provides
        // (decided.md, the coordinator's reading of 2026-12-22).
        let asked = frame(
            CLIENT,
            Transport::Udp,
            ((WORLD, 41000), (UPLINK, 5353)),
            false,
            b"\x12\x34\x00\x00",
        );
        let answered = frame(
            MACHINE,
            Transport::Udp,
            ((UPLINK, 5353), (WORLD, 41000)),
            false,
            b"\x00\x00\x84\x00",
        );
        assert_eq!(
            found(&[asked, answered]),
            ["udp/5353 answered 203.0.113.80 in the clear: ...."]
        );
    }

    #[test]
    fn the_links_a_machine_provides_are_its_provided_networks_with_an_address_of_its_own() {
        // Technique: equivalence partitioning of a networks file's lines
        // (atomos_config::expectations::wire::networks): provided with an
        // address and prefix, a client's, provided by DHCP, an address that
        // is none, a prefix past 32 and one with none. Oracle: the file's
        // form -- name, role, address as written -- and IPv4's prefixes,
        // 0 to 32.
        let line = |name: &str, role: &str, address: &str| {
            format!("{name}\t{role}\t{address}\t-\t-\t-\t-\t-\t-\t-\n")
        };
        let networks = [
            line("office", "provider", "192.168.10.1/24"),
            line("uplink", "consumer", "198.18.0.10/24"),
            line("guests", "provider", "dhcp"),
            line("lab", "provider", "lab-router/24"),
            line("wide", "provider", "10.0.0.1/33"),
            line("odd", "provider", "10.0.0.1/x"),
            line("all", "provider", "10.9.0.1/0"),
        ]
        .concat();
        assert_eq!(
            provided(&networks),
            [
                (Ipv4Addr::new(192, 168, 10, 1), 24),
                (Ipv4Addr::new(10, 9, 0, 1), 0)
            ]
        );
    }
}
