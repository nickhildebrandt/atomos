// SPDX-License-Identifier: Apache-2.0

//! `send-frame`: one Ethernet frame, written whole, sent on a card by a
//! packet socket -- what a pod's process holding `CAP_NET_RAW`, or a
//! `KubeVirt` guest on bridge binding, writes onto its port of the pods'
//! bridge (attack-r26): a UDP datagram from any hardware and IPv4 source,
//! tagged with a VLAN's id or not, and an ARP reply that says any address
//! is at any hardware address. The claim `k3s:pod_ports` sends each inside
//! a pod's network namespace and asks whether the bridge let it through.
//!
//! The frames are made here and covered by the unit tests; the one call
//! that sends them is [`on_card`].

use std::net::Ipv4Addr;

use atomos_packet::arp::{self, Operation, Packet};
use atomos_packet::ethernet::Address;

use crate::ingress::frames::{datagram, tagged};

/// What sends a frame: on the card of a name, the frame whole.
pub(super) type Sender<'s> = &'s dyn Fn(&str, &[u8]) -> Result<(), String>;

/// The source port of every datagram sent.
const SOURCE_PORT: u16 = 40_000;

/// `frame` sent on the card `card` of this network namespace, by a packet
/// socket on it. Needs `CAP_NET_RAW`.
///
/// # Errors
///
/// No card of the name here, or a socket or a send the kernel refused.
pub(super) fn on_card(card: &str, frame: &[u8]) -> Result<(), String> {
    let refused = |error: std::io::Error| format!("{card}: {}", atomos_error::said(&error));
    let (socket, address) = crate::probe::alone::on_card(card).map_err(refused)?;
    atomos_syscall::net::sendto(&socket, frame, &address)
        .map(drop)
        .map_err(|error| refused(error.into()))
}

/// `send-frame <card> <destination> <source> udp <from> <to> <port> <word>
/// [<vlan>]` -- a UDP datagram from the IPv4 address `from` to `to` at
/// `port`, carrying `word`, tagged with the VLAN's id `vlan` (0 to 4094: 0
/// is a priority tag, which Linux takes as none) where one is given -- or
/// `send-frame <card> <destination> <source> arp-reply <sender's hardware
/// address> <sender's address> <target's hardware address> <target's
/// address>`, each in a frame from the hardware address `source` to
/// `destination`, sent by `send` on `card`: said as `sent <bytes> bytes on
/// <card>`.
///
/// # Errors
///
/// Arguments that are not one of those, or what `send` said.
pub(super) fn verb(arguments: &[String], send: Sender<'_>) -> Result<String, String> {
    let [card, destination, source, kind, rest @ ..] = arguments else {
        return Err(
            "takes a card, a destination's and a source's hardware address, then udp or \
             arp-reply and what it says"
                .to_owned(),
        );
    };
    let (destination, source) = (hardware(destination)?, hardware(source)?);
    let frame = match (kind.as_str(), rest) {
        ("udp", [from, to, port, word, vlan @ ..]) => {
            let port = port
                .parse::<u16>()
                .map_err(|_| format!("{port:?} is no port"))?;
            let frame = datagram(
                (destination, source),
                (address(from)?, address(to)?),
                (SOURCE_PORT, port),
                word.as_bytes(),
            );
            match vlan {
                [] => frame,
                [vlan] => tagged(
                    &frame,
                    vlan.parse::<u16>()
                        .ok()
                        .filter(|vlan| *vlan < 4095)
                        .ok_or_else(|| format!("{vlan:?} is no VLAN's id"))?,
                ),
                _ => return Err("udp takes one VLAN's id at most".to_owned()),
            }
        }
        (
            "arp-reply",
            [
                sender_hardware,
                sender_address,
                target_hardware,
                target_address,
            ],
        ) => arp::frame(
            destination,
            source,
            &Packet {
                operation: Operation::Reply,
                sender_hardware: hardware(sender_hardware)?,
                sender_address: address(sender_address)?,
                target_hardware: hardware(target_hardware)?,
                target_address: address(target_address)?,
            },
        ),
        _ => {
            return Err(format!(
                "{kind} {rest:?} is neither udp <from> <to> <port> <word> [<vlan>] nor arp-reply \
                 <sender's hardware address> <sender's address> <target's hardware address> \
                 <target's address>"
            ));
        }
    };
    send(card, &frame)?;
    Ok(format!("sent {} bytes on {card}", frame.len()))
}

/// The hardware address `text` writes as six pairs of hexadecimal digits
/// joined by colons.
fn hardware(text: &str) -> Result<Address, String> {
    let mut address = [0_u8; 6];
    let mut pairs = text.split(':');
    for byte in &mut address {
        *byte = pairs
            .next()
            .filter(|pair| pair.len() == 2)
            .and_then(|pair| u8::from_str_radix(pair, 16).ok())
            .ok_or_else(|| format!("{text:?} is no hardware address"))?;
    }
    match pairs.next() {
        None => Ok(address),
        Some(_) => Err(format!("{text:?} is no hardware address")),
    }
}

/// The IPv4 address `text` writes.
fn address(text: &str) -> Result<Ipv4Addr, String> {
    text.parse()
        .map_err(|_| format!("{text:?} is no IPv4 address"))
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::net::Ipv4Addr;

    use atomos_packet::arp::{self, Operation};
    use atomos_packet::ethernet::{self, ARP, IPV4, Tag, VLAN};
    use atomos_packet::{ipv4, udp};
    use atomos_testkit::timeout::Timeout;

    use super::{on_card, verb};

    fn words(words: &[&str]) -> Vec<String> {
        words.iter().map(|&word| word.to_owned()).collect()
    }

    /// Each frame a sender kept, with the card it was sent on.
    type Kept = Vec<(String, Vec<u8>)>;

    /// What `send-frame` with `arguments` sent, by a sender that keeps it,
    /// and what it said.
    fn sent(arguments: &[&str]) -> (Result<String, String>, Kept) {
        let kept = RefCell::new(Vec::new());
        let send = |card: &str, frame: &[u8]| -> Result<(), String> {
            kept.borrow_mut().push((card.to_owned(), frame.to_vec()));
            Ok(())
        };
        let said = verb(&words(arguments), &send);
        (said, kept.into_inner())
    }

    /// Verifies: M5.157. Technique: partition. Oracle: reference.
    ///
    /// `send-frame ... udp` sends one Ethernet II frame from the source to the
    /// destination hardware address carrying an IPv4 datagram from the address
    /// given -- whatever the card's own is -- to the port given, its payload
    /// the word; tagged with a VLAN's id, the priority tag 0 among them, where
    /// one is given. Inputs: partition (untagged, VID 0, VID 5). Decided by:
    /// atomos-packet's readers of Ethernet, IPv4 and UDP.
    #[test]
    fn a_datagram_is_sent_from_any_source_tagged_or_not() {
        let (said, frames) = sent(&[
            "eth0",
            "0a:58:0a:2a:00:03",
            "0a:58:0a:2a:00:05",
            "udp",
            "10.42.0.4",
            "10.42.0.3",
            "7001",
            "forged",
        ]);
        let [(card, frame)]: &[_; 1] = frames.as_slice().try_into().expect("one frame");
        assert_eq!(said, Ok(format!("sent {} bytes on eth0", frame.len())));
        assert_eq!(card, "eth0");
        let read = ethernet::read(frame).expect("a frame");
        assert_eq!(read.destination, [0x0a, 0x58, 0x0a, 0x2a, 0x00, 0x03]);
        assert_eq!(read.source, [0x0a, 0x58, 0x0a, 0x2a, 0x00, 0x05]);
        assert_eq!(read.ethertype, IPV4);
        let packet = ipv4::read(read.payload).expect("IPv4");
        assert_eq!(
            (packet.header.source, packet.header.destination),
            (Ipv4Addr::new(10, 42, 0, 4), Ipv4Addr::new(10, 42, 0, 3))
        );
        let datagram = udp::read(packet.payload).expect("UDP");
        assert_eq!(
            (
                datagram.header.source_port,
                datagram.header.destination_port
            ),
            (40_000, 7001)
        );
        assert_eq!(datagram.data, b"forged");
        for vlan in [0, 5] {
            let (_, frames) = sent(&[
                "eth0",
                "0a:58:0a:2a:00:03",
                "0a:58:0a:2a:00:05",
                "udp",
                "10.9.1.12",
                "10.42.0.3",
                "7001",
                "tagged",
                &vlan.to_string(),
            ]);
            let [(_, frame)]: &[_; 1] = frames.as_slice().try_into().expect("one frame");
            let read = ethernet::read(frame).expect("a frame");
            assert_eq!(read.ethertype, VLAN);
            let (tag, inner) = ethernet::untag(read).expect("tagged");
            assert_eq!(tag, Some(Tag::of(vlan)));
            assert_eq!(inner.ethertype, IPV4);
        }
    }

    /// Verifies: M5.157. Technique: partition. Oracle: reference.
    ///
    /// `send-frame ... arp-reply` sends one ARP reply over Ethernet for IPv4
    /// that says the sender's address is at the sender's hardware address --
    /// told apart from the frame's own source -- to the target given. Inputs:
    /// one reply whose sender and frame source differ. Decided by:
    /// atomos-packet's reader of ARP.
    #[test]
    fn an_arp_reply_says_any_address_is_at_any_hardware_address() {
        let (said, frames) = sent(&[
            "eth0",
            "0a:58:0a:2a:00:01",
            "0a:58:0a:2a:00:05",
            "arp-reply",
            "0a:58:0a:2a:00:03",
            "10.42.0.1",
            "0a:58:0a:2a:00:01",
            "10.42.0.3",
        ]);
        let [(_, frame)]: &[_; 1] = frames.as_slice().try_into().expect("one frame");
        assert_eq!(said, Ok(format!("sent {} bytes on eth0", frame.len())));
        let read = ethernet::read(frame).expect("a frame");
        assert_eq!(read.ethertype, ARP);
        assert_eq!(read.source, [0x0a, 0x58, 0x0a, 0x2a, 0x00, 0x05]);
        let packet = arp::read(read.payload).expect("ARP");
        assert_eq!(packet.operation, Operation::Reply);
        assert_eq!(packet.sender_hardware, [0x0a, 0x58, 0x0a, 0x2a, 0x00, 0x03]);
        assert_eq!(packet.sender_address, Ipv4Addr::new(10, 42, 0, 1));
        assert_eq!(packet.target_hardware, [0x0a, 0x58, 0x0a, 0x2a, 0x00, 0x01]);
        assert_eq!(packet.target_address, Ipv4Addr::new(10, 42, 0, 3));
    }

    /// Verifies: M5.157. Technique: partition, boundary. Oracle: specification.
    ///
    /// arguments that make no frame are refused, saying why, and nothing is
    /// sent; a send that failed is said. Inputs: partition (too few, each
    /// malformed field, an unknown kind, two VLANs, a VLAN of 4095, a refused
    /// send). Decided by: the verb's usage.
    #[test]
    fn what_makes_no_frame_is_refused_and_a_failed_send_said() {
        let (a, b) = ("0a:58:0a:2a:00:03", "0a:58:0a:2a:00:05");
        for (arguments, why) in [
            (vec!["eth0", a, b], "takes a card"),
            (
                vec!["eth0", "0a:58", b, "udp"],
                "\"0a:58\" is no hardware address",
            ),
            (
                vec!["eth0", a, "0a:58:0a:2a:00:05:01", "udp"],
                "is no hardware address",
            ),
            (
                vec!["eth0", a, "0a:58:0a:2a:00:zz", "udp"],
                "is no hardware address",
            ),
            (
                vec!["eth0", a, "0a:58:0a:2a:00:005", "udp"],
                "is no hardware address",
            ),
            (
                vec!["eth0", a, b, "udp", "x", "10.42.0.3", "1", "w"],
                "\"x\" is no IPv4",
            ),
            (
                vec!["eth0", a, b, "udp", "10.42.0.4", "y", "1", "w"],
                "\"y\" is no IPv4",
            ),
            (
                vec!["eth0", a, b, "udp", "10.42.0.4", "10.42.0.3", "p", "w"],
                "\"p\" is no port",
            ),
            (
                vec![
                    "eth0",
                    a,
                    b,
                    "udp",
                    "10.42.0.4",
                    "10.42.0.3",
                    "1",
                    "w",
                    "4095",
                ],
                "\"4095\" is no VLAN's id",
            ),
            (
                vec![
                    "eth0",
                    a,
                    b,
                    "udp",
                    "10.42.0.4",
                    "10.42.0.3",
                    "1",
                    "w",
                    "0",
                    "5",
                ],
                "one VLAN's id at most",
            ),
            (vec!["eth0", a, b, "udp", "10.42.0.4"], "is neither udp"),
            (
                vec!["eth0", a, b, "arp-reply", a, "10.42.0.1", a],
                "is neither udp",
            ),
            (
                vec!["eth0", a, b, "arp-reply", "x", "10.42.0.1", a, "10.42.0.3"],
                "no hardware",
            ),
            (
                vec!["eth0", a, b, "arp-reply", a, "z", a, "10.42.0.3"],
                "\"z\" is no IPv4",
            ),
            (
                vec!["eth0", a, b, "ipv6", "1"],
                "ipv6 [\"1\"] is neither udp",
            ),
        ] {
            let (said, frames) = sent(&arguments);
            assert!(
                said.as_ref().is_err_and(|said| said.contains(why)),
                "{said:?}: {why}"
            );
            assert!(frames.is_empty(), "{arguments:?}");
        }
        let refused = |_: &str, _: &[u8]| -> Result<(), String> { Err("eth0: refused".to_owned()) };
        assert_eq!(
            verb(
                &words(&["eth0", a, b, "udp", "10.42.0.4", "10.42.0.3", "1", "w"]),
                &refused
            ),
            Err("eth0: refused".to_owned())
        );
    }

    /// Verifies: M5.157. Technique: partition. Oracle: observation.
    ///
    /// a card not in this namespace is said by its name, and nothing is sent.
    /// Inputs: a name no card has. Decided by: the kernel's refusal of the
    /// name.
    #[test]
    fn a_card_not_here_is_said() {
        assert!(
            on_card("atomos-none0", &[0; 60]).is_err_and(|why| why.starts_with("atomos-none0: ")),
            "said"
        );
    }

    /// Set where a test runs inside its namespace.
    const INSIDE: &str = "ATOMOS_TESTD_FRAMES_INSIDE";

    /// Verifies: M5.157. Technique: partition. Oracle: observation.
    ///
    /// a frame is sent whole on a card that is up, and a card that is down
    /// refuses it, said by the card's name -- in a user and network namespace
    /// of the test's own, where it is root and holds `CAP_NET_RAW`. Inputs:
    /// the namespace's loopback card, down as it starts, then up. Decided by:
    /// the kernel's packet socket.
    #[test]
    fn a_frame_is_sent_on_a_card_that_is_up_and_refused_by_one_down() {
        if std::env::var_os(INSIDE).is_none() {
            let out = atomos_testkit::run::command("timeout")
                .arg(Timeout::Start.duration().as_secs().to_string())
                .args(["unshare", "--map-root-user", "--net"])
                .arg(std::env::current_exe().expect("the test's own binary"))
                .args([
                    "--exact",
                    "pods::frames::tests::a_frame_is_sent_on_a_card_that_is_up_and_refused_by_one_down",
                    "--nocapture",
                    "--test-threads=1",
                ])
                .env(INSIDE, "1")
                .output()
                .expect("timeout and unshare are installed");
            let said = format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            assert!(out.status.success() && said.contains("1 passed"), "{said}");
            return;
        }
        let frame = [0xff; 60];
        assert!(
            on_card("lo", &frame).is_err_and(|why| why.starts_with("lo: ")),
            "a card down refuses"
        );
        let up = atomos_testkit::run::command("ip")
            .args(["link", "set", "lo", "up"])
            .output()
            .expect("ip is installed");
        assert!(up.status.success(), "{up:?}");
        assert_eq!(on_card("lo", &frame), Ok(()));
    }
}
