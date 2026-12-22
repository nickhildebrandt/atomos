// SPDX-License-Identifier: Apache-2.0

//! What a run saw of the surface a project declared (draft decision 0277 §9,
//! roadmap M3.154): each port of the machine's that took a connection
//! while one of the project's tests was asked, by the test -- read from
//! the captures a run takes of the machine's cards where it keeps them
//! ("What crossed the wires", [`super::traffic`]) at the run's end, before a
//! passing run deletes them; nothing is kept longer for it.
//!
//! **A test's window is told by where the captures stood, not by a clock.**
//! The prober asks the project's tests one at a time ([`super::telling`]);
//! before each is asked, and once it is answered, the length of each card's
//! capture is read. QEMU writes a frame to its capture as it passes the
//! card, unbuffered, before the frame reaches the switch -- so every frame
//! of a connection the test made, which the prober had to see before it
//! could answer, lies between the two lengths. A clock would not do: the
//! capture's times are the machine's virtual clock from a start counted in
//! whole seconds, which no clock of this machine's keeps.
//!
//! A port took a connection where the machine answered the prober's SYN
//! with SYN and ACK from it (RFC 9293 section 3.5) -- or, over UDP, which
//! has no handshake, where the machine answered a datagram the prober sent
//! it first: from the port the prober's went to, back to the port it came
//! from. Each from an address the machine's card claims to ARP: what it
//! only forwards from another network, a router's way, is no connection of
//! its, nor is what it asks of its own accord -- an address, the time. The network is the one the card
//! carries untagged, or the one whose VLAN the frame is tagged with. What
//! a machine's own daemon asks, and a test another machine asks of it, is
//! asked inside a machine, at no moment the run marks: such a test reaches
//! the surface by what it names alone.

use std::collections::BTreeSet;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, anyhow};
use atomos_config::coverage::record::Connection;
use atomos_config::schema::firewall::Port;

use super::plan::Wire;
use super::traffic::{self, Packet, Transport};

/// The moments around each test the prober was asked, by where the
/// captures of the machine's cards stood.
#[derive(Debug, Default)]
pub(super) struct Windows {
    /// Each card's capture, in the order of the machine's cards; none
    /// where the run keeps no capture.
    files: Vec<PathBuf>,
    /// Each test asked, with each capture's length before it was asked
    /// and once it was answered.
    asked: Vec<Window>,
}

/// One test, and where each capture stood around it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Window {
    /// The test's claim, `tests:<name>`.
    test: String,
    /// Each capture's length, in bytes, before it was asked.
    from: Vec<u64>,
    /// Each capture's length, in bytes, once it was answered.
    to: Vec<u64>,
}

impl Windows {
    /// For a run in `run` of a machine with `cards` cards, each captured
    /// where `captured` says the run keeps every frame.
    pub(super) fn of(run: &Path, cards: usize, captured: bool) -> Self {
        Self {
            files: if captured {
                (0..cards)
                    .map(|index| run.join(format!("card{index}.pcap")))
                    .collect()
            } else {
                Vec::new()
            },
            asked: Vec::new(),
        }
    }

    /// Whether the run keeps captures of the machine's cards.
    pub(super) fn kept(&self) -> bool {
        !self.files.is_empty()
    }

    /// Where each capture stands: its length, or nothing yet.
    fn lengths(&self) -> Vec<u64> {
        self.files
            .iter()
            .map(|file| std::fs::metadata(file).map_or(0, |metadata| metadata.len()))
            .collect()
    }

    /// `asking` the test `test`, with where each capture stood around it
    /// kept -- where the run keeps captures.
    pub(super) fn around<T>(
        &mut self,
        test: &str,
        asking: impl FnOnce() -> Result<T>,
    ) -> Result<T> {
        let from = self.lengths();
        let answer = asking()?;
        if !self.files.is_empty() {
            self.asked.push(Window {
                test: test.to_owned(),
                from,
                to: self.lengths(),
            });
        }
        Ok(answer)
    }

    /// Each port of the machine `machine`'s on `wires` that took a
    /// connection while a test was asked, read from its captures; `networks`
    /// the networks its image carries, a line each, which say each one's
    /// VLAN.
    ///
    /// # Errors
    ///
    /// A capture that cannot be read, or is not pcap's.
    pub(super) fn connections(
        &self,
        machine: &str,
        wires: &[Wire],
        networks: &str,
    ) -> Result<Vec<Connection>> {
        let mut out = Vec::new();
        for (index, (file, wire)) in self.files.iter().zip(wires).enumerate() {
            let card = traffic::hardware(&wire.card).map_err(|why| anyhow!(why))?;
            let prober = traffic::hardware(&wire.prober).map_err(|why| anyhow!(why))?;
            let capture =
                std::fs::read(file).with_context(|| format!("reading {}", file.display()))?;
            let mut read = traffic::Capture::default();
            traffic::read(&capture, &mut read)
                .map_err(|why| anyhow!("{}: {why}", file.display()))?;
            for (packet, port) in taken(&read, card, prober) {
                let Some(network) = carried(wire, packet.vlan, networks) else {
                    continue;
                };
                let at = packet.at_byte as u64;
                for window in self.asked.iter().filter(|window| {
                    window.from.get(index).is_some_and(|from| *from <= at)
                        && window.to.get(index).is_some_and(|to| at < *to)
                }) {
                    out.push(Connection {
                        machine: machine.to_owned(),
                        test: window.test.clone(),
                        network: network.to_owned(),
                        port,
                    });
                }
            }
        }
        out.sort();
        out.dedup();
        Ok(out)
    }
}

/// Each frame of `read` with which a port of the machine whose card is
/// `card` took a connection of the prober's, whose card is `prober`, and
/// the port: a SYN-ACK, or a UDP answer -- the machine's frame to the prober,
/// from an address the machine's card claims to ARP, so that what it only
/// forwards, and a neighbour's, is none. A UDP conversation is the prober's
/// where its datagram was the first of the two ports': what the machine
/// asks of its own accord -- an address, the time -- and is answered is
/// none.
fn taken(read: &traffic::Capture, card: [u8; 6], prober: [u8; 6]) -> Vec<(&Packet, Port)> {
    let own: Vec<Ipv4Addr> = read
        .claimed
        .iter()
        .filter(|(claimant, _)| *claimant == card)
        .map(|(_, address)| *address)
        .collect();
    // Each UDP conversation by the machine's port and the prober's: those
    // begun, and of them the ones the prober began.
    let (mut begun, mut opened) = (BTreeSet::new(), BTreeSet::new());
    let mut out = Vec::new();
    for packet in &read.packets {
        let asking = packet.from_card == prober && packet.to_card == card;
        let answering = packet.from_card == card && packet.to_card == prober;
        let port = match packet.protocol {
            Transport::Udp if asking => {
                let conversation = (packet.destination.1, packet.source.1);
                if begun.insert(conversation) {
                    opened.insert(conversation);
                }
                continue;
            }
            Transport::Udp if answering => {
                let conversation = (packet.source.1, packet.destination.1);
                begun.insert(conversation);
                if !opened.contains(&conversation) {
                    continue;
                }
                Port::udp(packet.source.1)
            }
            Transport::Tcp if answering && packet.accepts => Port::tcp(packet.source.1),
            Transport::Tcp | Transport::Udp => continue,
        };
        if own.contains(&packet.source.0) {
            out.push((packet, port));
        }
    }
    out
}

/// The network a frame on `wire` is on: the one the wire carries untagged
/// where it has no tag, else the one it carries tagged whose VLAN, by the
/// image's `networks` lines (`<name>\t<role>\t<address>\t<vlan>...`), is
/// the tag's.
fn carried<'a>(wire: &'a Wire, vlan: Option<u16>, networks: &str) -> Option<&'a str> {
    wire.carries
        .iter()
        .find(|(network, tagged)| match vlan {
            None => !tagged,
            Some(vlan) => {
                *tagged
                    && networks.lines().any(|line| {
                        let fields: Vec<&str> = line.split('\t').collect();
                        fields.first() == Some(&network.as_str())
                            && fields.get(3) == Some(&vlan.to_string().as_str())
                    })
            }
        })
        .map(|(network, _)| network.as_str())
}

/// The tests of what a run saw, and the captures they are built of -- from
/// the formats they are read by: pcap's file, Ethernet's frame, IEEE
/// 802.1Q's tag, ARP's, IPv4's, TCP's and UDP's headers.
#[cfg(test)]
pub(crate) mod tests {
    use std::path::Path;

    use atomos_config::coverage::record::Connection;
    use atomos_config::schema::firewall::Port;

    use super::{Window, Windows};
    use crate::testing::plan::{Placed, Wire};

    /// The machine's card.
    const MACHINE: [u8; 6] = [0x52, 0x54, 0x00, 0xa0, 0x00, 0x00];
    /// The prober's card on the machine's wire.
    const PROBER: [u8; 6] = [0x52, 0x54, 0x00, 0xa1, 0x00, 0x00];
    /// The machine's address, which its card claims to ARP.
    const OWN: [u8; 4] = [192, 168, 10, 1];
    /// The prober's address.
    const ASKING: [u8; 4] = [192, 168, 10, 131];

    /// Two ends of a conversation, each an address and a port.
    type Ends = (([u8; 4], u16), ([u8; 4], u16));

    /// A TCP segment between `cards`, between `ends`, with the flags
    /// `flags` (RFC 9293 section 3.1: SYN 0x02, ACK 0x10) -- tagged with
    /// `vlan` where there is one.
    fn segment(
        cards: ([u8; 6], [u8; 6]),
        (from, to): Ends,
        flags: u8,
        vlan: Option<u16>,
    ) -> Vec<u8> {
        let mut tcp = Vec::new();
        tcp.extend(from.1.to_be_bytes());
        tcp.extend(to.1.to_be_bytes());
        tcp.extend([0; 8]);
        tcp.push(5 << 4);
        tcp.push(flags);
        tcp.extend([0; 6]);
        framed(cards, (from.0, to.0), (6, &tcp), vlan)
    }

    /// A UDP datagram between `cards`, between `ends`, carrying nothing
    /// (RFC 768: the ports, the length, the checksum).
    fn datagram(cards: ([u8; 6], [u8; 6]), (from, to): Ends) -> Vec<u8> {
        let mut udp = Vec::new();
        udp.extend(from.1.to_be_bytes());
        udp.extend(to.1.to_be_bytes());
        udp.extend(8u16.to_be_bytes());
        udp.extend([0; 2]);
        framed(cards, (from.0, to.0), (17, &udp), None)
    }

    /// An ARP reply from `card`, which says it has `address` (RFC 826:
    /// Ethernet and IPv4, the sender's hardware and protocol addresses
    /// after the operation).
    fn arp(card: [u8; 6], address: [u8; 4]) -> Vec<u8> {
        let mut frame = PROBER.to_vec();
        frame.extend(card);
        frame.extend([0x08, 0x06, 0, 1, 0x08, 0x00, 6, 4, 0, 2]);
        frame.extend(card);
        frame.extend(address);
        frame.extend(PROBER);
        frame.extend(ASKING);
        frame
    }

    /// `carried`, of the IP protocol `protocol`, in an IPv4 packet (RFC
    /// 791) from `from` to `to`, in an Ethernet frame between `cards` --
    /// tagged with `vlan` where there is one (IEEE 802.1Q).
    fn framed(
        (card, to_card): ([u8; 6], [u8; 6]),
        (from, to): ([u8; 4], [u8; 4]),
        (protocol, carried): (u8, &[u8]),
        vlan: Option<u16>,
    ) -> Vec<u8> {
        let total = u16::try_from(20 + carried.len()).expect("small");
        let mut ip = vec![0x45, 0];
        ip.extend(total.to_be_bytes());
        ip.extend([0, 0, 0, 0, 64, protocol, 0, 0]);
        ip.extend(from);
        ip.extend(to);
        ip.extend(carried);
        let mut frame = to_card.to_vec();
        frame.extend(card);
        if let Some(vlan) = vlan {
            frame.extend([0x81, 0x00]);
            frame.extend(vlan.to_be_bytes());
        }
        frame.extend([0x08, 0x00]);
        frame.extend(ip);
        frame
    }

    /// A pcap file's global header (pcap's file format: magic, version
    /// 2.4, snap length 128, link type 1, Ethernet).
    fn header() -> Vec<u8> {
        vec![
            0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 128, 0, 0, 0, 1, 0, 0, 0,
        ]
    }

    /// `frame` as a record of the capture: its header, then the frame.
    fn record(frame: &[u8]) -> Vec<u8> {
        let length = u32::try_from(frame.len()).expect("small");
        let mut out = Vec::new();
        out.extend(7u32.to_le_bytes());
        out.extend(0u32.to_le_bytes());
        out.extend(length.to_le_bytes());
        out.extend(length.to_le_bytes());
        out.extend(frame);
        out
    }

    /// A handshake the prober makes to `port` of the machine: its SYN, the
    /// machine's SYN-ACK and its ACK -- tagged with `vlan` where there is
    /// one.
    pub(crate) fn handshake(port: u16, vlan: Option<u16>) -> Vec<u8> {
        let ends = ((ASKING, 40000), (OWN, port));
        let back = ((OWN, port), (ASKING, 40000));
        [
            record(&segment((PROBER, MACHINE), ends, 0x02, vlan)),
            record(&segment((MACHINE, PROBER), back, 0x12, vlan)),
            record(&segment((PROBER, MACHINE), ends, 0x10, vlan)),
        ]
        .concat()
    }

    /// A capture's start: its header, and the machine's card claiming its
    /// address -- as it answers ARP once the prober asks who has it.
    pub(crate) fn begun() -> Vec<u8> {
        [header(), record(&arp(MACHINE, OWN))].concat()
    }

    /// The machine's one wire, carrying `plant` untagged and `sensors`
    /// tagged with VLAN 20.
    fn wire() -> Wire {
        Wire {
            placed: Placed::Anywhere,
            card: "52:54:00:a0:00:00".to_owned(),
            prober: "52:54:00:a1:00:00".to_owned(),
            carries: vec![("plant".to_owned(), false), ("sensors".to_owned(), true)],
        }
    }

    /// The networks the machine's image carries, as their lines say them.
    const NETWORKS: &str = "plant\tconsumer\tdhcp\t-\t-\t-\t-\t-\t-\t-\nsensors\tconsumer\tdhcp\t20\t-\t-\t-\ttagged\t-\t-\n";

    /// Windows over the one capture at `file`.
    fn windows(file: &Path, asked: Vec<Window>) -> Windows {
        Windows {
            files: vec![file.to_owned()],
            asked,
        }
    }

    /// The connection of the machine's port `port` on `network` while
    /// `test` was asked.
    fn connection(test: &str, network: &str, port: u16) -> Connection {
        Connection {
            machine: "sensor01".to_owned(),
            test: format!("tests:{test}"),
            network: network.to_owned(),
            port: Port::tcp(port),
        }
    }

    #[test]
    fn a_port_took_a_connection_in_a_window_where_its_syn_ack_was_written_there() {
        // The oracle is pcap's file format and TCP's handshake (RFC 9293
        // section 3.5): a capture built of three handshakes, the windows
        // drawn at the byte offsets between them -- each SYN-ACK from the
        // machine's card inside its test's window and outside the others'.
        // Boundaries: a window that ends where the next begins, one that
        // holds nothing, a SYN-ACK of the prober's own, which no port of
        // the machine's sent, and one the machine only forwards -- from an
        // address its card never claimed, a router's way -- or sends to
        // another card than the prober's.
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let file = directory.path().join("card0.pcap");
        let first = handshake(8080, None);
        let second = handshake(8443, Some(20));
        let theirs = [
            record(&segment(
                (PROBER, MACHINE),
                ((ASKING, 5000), (OWN, 40001)),
                0x12,
                None,
            )),
            record(&segment(
                (MACHINE, PROBER),
                (([203, 0, 113, 7], 443), (ASKING, 40002)),
                0x12,
                None,
            )),
            record(&segment(
                (MACHINE, [0x52, 0x54, 0x00, 0xa2, 0x00, 0x00]),
                ((OWN, 8081), ([192, 168, 10, 132], 40003)),
                0x12,
                None,
            )),
        ]
        .concat();
        let third = handshake(9000, None);
        let at = |parts: &[&[u8]]| -> u64 { parts.iter().map(|part| part.len() as u64).sum() };
        let head = begun();
        let capture = [head.as_slice(), &first, &second, &theirs, &third].concat();
        std::fs::write(&file, &capture).expect("written");
        let one = at(&[&head]);
        let two = at(&[&head, &first]);
        let three = at(&[&head, &first, &second]);
        let four = at(&[&head, &first, &second, &theirs]);
        // The third handshake's SYN-ACK, after its SYN.
        let accepted = four + at(&[&third[..third.len() / 3]]);
        let window = |test: &str, from: u64, to: u64| Window {
            test: format!("tests:{test}"),
            from: vec![from],
            to: vec![to],
        };
        let seen = windows(
            &file,
            vec![
                window("readings", one, two),
                window("tagged", two, three),
                window("nothing", three, four),
                window("after", accepted + 1, at(&[&capture])),
            ],
        )
        .connections("sensor01", &[wire()], NETWORKS)
        .expect("read");
        assert_eq!(
            seen,
            [
                connection("readings", "plant", 8080),
                connection("tagged", "sensors", 8443),
            ]
        );
        // The last window begins a byte after the third handshake's SYN-ACK
        // does: the SYN-ACK is outside it, as a frame written before a test
        // was asked is. A window around every handshake holds each.
        let whole = windows(&file, vec![window("whole", one, at(&[&capture]))])
            .connections("sensor01", &[wire()], NETWORKS)
            .expect("read");
        assert_eq!(
            whole,
            [
                connection("whole", "plant", 8080),
                connection("whole", "plant", 9000),
                connection("whole", "sensors", 8443),
            ]
        );
    }

    #[test]
    fn a_udp_port_took_a_connection_where_the_machine_answered_the_prober_from_it() {
        // The oracle is pcap's file format and UDP's datagram (RFC 768),
        // which has no handshake: the machine's answer -- from the port the
        // prober's datagram went to, back to the port it came from --
        // inside the window. Boundaries: a datagram the machine sends of
        // its own accord, to a port the prober never sent from; a
        // conversation the machine began, which the prober answers and the
        // machine goes on with; an answer on a VLAN the wire does not
        // carry; and the prober's own ARP, which claims nothing of the
        // machine's.
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let file = directory.path().join("card0.pcap");
        let capture = [
            begun(),
            record(&datagram((PROBER, MACHINE), ((ASKING, 40002), (OWN, 5683)))),
            record(&datagram((MACHINE, PROBER), ((OWN, 5683), (ASKING, 40002)))),
            record(&datagram((MACHINE, PROBER), ((OWN, 123), (ASKING, 123)))),
            // The machine's own question, answered and asked again: the
            // conversation is the machine's, whatever came of it.
            record(&datagram((MACHINE, PROBER), ((OWN, 68), (ASKING, 67)))),
            record(&datagram((PROBER, MACHINE), ((ASKING, 67), (OWN, 68)))),
            record(&datagram((MACHINE, PROBER), ((OWN, 68), (ASKING, 67)))),
            record(&segment(
                (MACHINE, PROBER),
                ((OWN, 8080), (ASKING, 40000)),
                0x12,
                Some(30),
            )),
            record(&arp(PROBER, ASKING)),
        ]
        .concat();
        std::fs::write(&file, &capture).expect("written");
        let seen = windows(
            &file,
            vec![Window {
                test: "tests:readings".to_owned(),
                from: vec![begun().len() as u64],
                to: vec![capture.len() as u64],
            }],
        )
        .connections("sensor01", &[wire()], NETWORKS)
        .expect("read");
        assert_eq!(
            seen,
            [Connection {
                port: Port::udp(5683),
                ..connection("readings", "plant", 0)
            }]
        );
    }

    #[test]
    fn a_capture_that_cannot_be_read_is_said_by_its_file() {
        // Technique: equivalence partitioning over what is not a capture of
        // the machine's: a wire whose card is no hardware address, a file
        // that is not there, and one that is not pcap's. Oracle: the error,
        // which names the file or the address.
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let file = directory.path().join("card0.pcap");
        let asked = windows(&file, Vec::new());
        let unread = asked
            .connections("sensor01", &[wire()], NETWORKS)
            .expect_err("not there");
        assert!(
            atomos_error::said(unread.as_ref())
                .starts_with(&format!("reading {}: ", file.display()))
        );
        std::fs::write(&file, b"no capture").expect("written");
        let foreign = asked
            .connections("sensor01", &[wire()], NETWORKS)
            .expect_err("not pcap's");
        assert!(atomos_error::said(foreign.as_ref()).starts_with(&format!("{}: ", file.display())));
        let unnamed = Wire {
            card: "no card".to_owned(),
            ..wire()
        };
        let named = asked
            .connections("sensor01", &[unnamed], NETWORKS)
            .expect_err("no address");
        assert_eq!(
            atomos_error::said(named.as_ref()),
            "\"no card\" is no hardware address"
        );
        let unasked = Wire {
            prober: "no prober".to_owned(),
            ..wire()
        };
        let prober = asked
            .connections("sensor01", &[unasked], NETWORKS)
            .expect_err("no address");
        assert_eq!(
            atomos_error::said(prober.as_ref()),
            "\"no prober\" is no hardware address"
        );
    }

    #[test]
    fn a_window_is_drawn_around_a_test_where_the_run_keeps_captures_and_not_otherwise() {
        // A state transition: before, asked, answered -- the lengths read
        // on either side of the ask, the answer handed on; and a run that
        // keeps no capture draws none.
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let file = directory.path().join("card0.pcap");
        std::fs::write(&file, header()).expect("written");
        let mut kept = Windows::of(directory.path(), 1, true);
        let answer = kept
            .around("tests:readings", || {
                std::fs::write(&file, [header(), handshake(8080, None)].concat())?;
                Ok("answered")
            })
            .expect("asked");
        assert_eq!(answer, "answered");
        assert_eq!(
            kept.asked,
            [Window {
                test: "tests:readings".to_owned(),
                from: vec![24],
                to: vec![24 + handshake(8080, None).len() as u64],
            }]
        );
        assert!(kept.kept());
        let mut none = Windows::of(directory.path(), 1, false);
        none.around("tests:readings", || Ok(())).expect("asked");
        assert_eq!(none.asked, []);
        assert!(!none.kept());
        assert_eq!(
            none.connections("sensor01", &[wire()], NETWORKS)
                .expect("nothing to read"),
            []
        );
        // A test that could not be asked draws no window, and says why.
        let failed = kept.around("tests:other", || -> anyhow::Result<()> {
            anyhow::bail!("the prober is gone")
        });
        assert!(failed.is_err());
        assert_eq!(kept.asked.len(), 1);
    }
}
