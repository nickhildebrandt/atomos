// SPDX-License-Identifier: Apache-2.0

//! What crossed the wires of a run, looked through for plaintext (round 14's
//! security scan by default): every frame of the image's cards, captured by
//! QEMU from its first boot to its last round, and of them what the machine
//! said -- in the clear where it should not have. Exempt by protocol: DHCP,
//! DNS and NTP (decided.md, "What atomos exposes through the YAML is
//! encrypted by default").

use std::collections::BTreeMap;
use std::net::Ipv4Addr;

/// How an ACME server asks a site of Let's Encrypt's for its token, over
/// HTTP on 80 (RFC 8555, 8.3).
const CHALLENGED: &[u8] = b"GET /.well-known/acme-challenge/";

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
/// addresses: a line each, the same said once.
///
/// The machine's conversations are those one end of which is its own
/// address -- what it says it has, to ARP, or in a PPPoE session -- and not
/// those it only forwards between two others. What it answers on its own
/// ports is held to what each is: SSH on 22, TLS on 443, a redirect on 80;
/// the resolver, DHCP and the clock are exempt by protocol, and an
/// operator's own port opened as it is speaks the operator's protocol. What
/// it opens itself is TLS or SSH, or DNS, DHCP and NTP; a `WireGuard`
/// datagram is that. What it masquerades -- a client's, through it, from the
/// client's port -- is the client's.
pub(crate) fn findings(capture: &Capture, machine: &[[u8; 6]]) -> Vec<String> {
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
                asked: None,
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
        if !ours(packet) && !packet.payload.is_empty() && flow.asked.is_none() {
            flow.asked = Some(packet.payload.clone());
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
        if let Some(why) = judged(
            *protocol,
            answering,
            (*end, peer),
            (said, flow.asked.as_deref()),
        ) && !out.contains(&why)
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
    /// What the other end said first.
    asked: Option<Vec<u8>>,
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

/// Why what the machine said first in a conversation, at `end` to `peer`,
/// is plaintext it should not have sent -- `answering` where the other end
/// opened it, having `asked` what it said first -- or nothing.
fn judged(
    protocol: Transport,
    answering: bool,
    (end, peer): ((Ipv4Addr, u16), (Ipv4Addr, u16)),
    (said, asked): (&[u8], Option<&[u8]>),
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
            443 => tls,
            // The sites' redirect to 443: plaintext by protocol, and nothing
            // but where to go. And an ACME server's challenge of a site of
            // Let's Encrypt's, answered there as the protocol has it
            // (RFC 8555, 8.3): the token the server asked about, which is no
            // secret.
            80 => {
                said.starts_with(b"HTTP/1.1 30")
                    || said.starts_with(b"HTTP/1.0 30")
                    || asked.is_some_and(|asked| asked.starts_with(CHALLENGED))
            }
            // The resolver over TCP, exempt by protocol; and an operator's
            // own port, opened as it is: the operator's protocol, which the
            // build warned of.
            _ => true,
        },
        (Transport::Tcp, false) => tls || ssh || theirs == 53,
        (Transport::Udp, _) => exempt(ours) || exempt(theirs) || wireguard,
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
    use super::{Capture, Transport, findings, read};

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
    /// said, to ARP, that the office's address and the uplink's are its.
    fn found(frames: &[Vec<u8>]) -> Vec<String> {
        let mut all = vec![arp(MACHINE, OFFICE), arp(MACHINE, UPLINK)];
        all.extend(frames.iter().cloned());
        let mut captured = Capture::default();
        read(&capture(&all), &mut captured).expect("read");
        findings(&captured, &[MACHINE])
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
        // A refusal, as Caddy answers an auditor's offer of TLS 1.0.
        assert_eq!(
            answered(443, &[0x15, 0x03, 0x01, 0x00, 0x02, 0x02, 0x46]),
            Vec::<String>::new()
        );
        assert_eq!(answered(22, b"SSH-2.0-OpenSSH_10.0"), Vec::<String>::new());
        assert_eq!(
            answered(80, b"HTTP/1.1 308 Permanent Redirect\r\n"),
            Vec::<String>::new()
        );
        assert_eq!(
            answered(8080, b"HTTP/1.1 200 OK\r\n"),
            Vec::<String>::new(),
            "the operator's own"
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
        // On 80, a page answered to an ACME server's challenge -- the token,
        // over HTTP as the protocol has it -- and to nothing else.
        let to = |asked: &[u8]| {
            found(&[
                frame(
                    CLIENT,
                    Transport::Tcp,
                    ((LAPTOP, 40000), (OFFICE, 80)),
                    true,
                    b"",
                ),
                frame(
                    CLIENT,
                    Transport::Tcp,
                    ((LAPTOP, 40000), (OFFICE, 80)),
                    false,
                    asked,
                ),
                frame(
                    MACHINE,
                    Transport::Tcp,
                    ((OFFICE, 80), (LAPTOP, 40000)),
                    false,
                    b"HTTP/1.1 200 OK\r\n",
                ),
            ])
        };
        assert_eq!(
            to(b"GET /.well-known/acme-challenge/LoqXcYV8q5ONbJQxbmR7SCTNo3tiAXDfowyjxAjEuX0 HTTP/1.1\r\n"),
            Vec::<String>::new()
        );
        assert_eq!(
            to(b"GET /wiki HTTP/1.1\r\n"),
            ["tcp/80 answered 192.168.10.131 in the clear: HTTP/1.1 200 OK"]
        );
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
}
