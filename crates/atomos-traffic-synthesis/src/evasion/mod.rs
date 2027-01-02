// SPDX-License-Identifier: Apache-2.0

//! The evasions (REQ-IDS-37): flows whose bytes a target reads otherwise
//! than a naive reader of the wire does, each with the verdict the target
//! implies -- the shapes of Ptacek and Newsham 1998, of Novak 2005
//! ("Target-Based Fragmentation Reassembly") and Novak and Sturges 2007
//! ("Target-Based TCP Stream Reassembly"), HTTP-Evader's published classes
//! (noxxi.de, 2015) and Suricata's stream advisories of 2024 to 2026: more
//! than one SYN, an overlap with segments that do not adjoin, a window
//! scale above fourteen, a TLS handshake's header split across records.
//!
//! - **The probe rules** ([`PROBES`]): six rules of atomos's own, sids
//!   1000001 to 1000006, one for each layer a case hides its probe in --
//!   the stream, a datagram, a response's body, a request's target, a TLS
//!   server name, a DNS question. Every case is judged by one of them.
//! - **The verdict** is what the target reads: [`Verdict::Alert`] where
//!   the bytes it reads hold the probe. Where that depends on the target's
//!   policy of overlap ([`Policy`]), the case names the policy, and the
//!   oracle reassembler ([`read_stream`], [`read_datagram`]) reads the
//!   pieces as that target does -- the generator's own statement of the
//!   documentation, never an engine's code.
//! - **The decoy:** where two pieces hold the same place, one holds the
//!   probe and the other its sixteen-bit words in the reverse order -- a
//!   near miss of the probe whose ones'-complement sum is the probe's, so
//!   that a datagram's checksum holds whichever of the two a target keeps.
//!
//! The catalogue ([`catalogue`]) is seeded and pure: the same seed writes
//! the same bytes.

mod application;
mod fragments;
mod policy;
mod segments;

use std::net::{Ipv4Addr, Ipv6Addr};

use atomos_syscall_process::random::Seeded;

use crate::capture::Capture;
use crate::flow::{Addresses, Endpoints};
use crate::rule::Verdict;

pub use policy::{Policy, read_datagram, read_stream};

/// The content the stream's and the fragments' probe rules look for.
pub const PROBE: &[u8] = b"ATOMOS-EVASION-PROBE";

/// The request target the probe rule of a request's target looks for.
pub const PROBE_TARGET: &[u8] = b"/atomos-evasion-probe";

/// The name the probe rules of TLS's server name and of DNS's question
/// look for.
pub const PROBE_NAME: &[u8] = b"probe.atomos.example";

/// The probe rule of the stream a client sends.
pub const STREAM_PROBE: u32 = 1_000_001;

/// The probe rule of a UDP datagram, sent whole or in fragments.
pub const DATAGRAM_PROBE: u32 = 1_000_002;

/// The probe rule of an HTTP response's body.
pub const BODY_PROBE: u32 = 1_000_003;

/// The probe rule of an HTTP request's target.
pub const TARGET_PROBE: u32 = 1_000_004;

/// The probe rule of a TLS `ClientHello`'s server name.
pub const SERVER_NAME_PROBE: u32 = 1_000_005;

/// The probe rule of a DNS question's name.
pub const QUESTION_PROBE: u32 = 1_000_006;

/// The probe rules every evasion is judged by: atomos's own, in Suricata
/// 8's rule language, one a line, sids 1000001 to 1000006 -- the range of
/// local rules, below Emerging Threats' 2000000. The stream's is
/// `tcp-stream`: it inspects the reassembled stream alone, as a silent
/// case of the stream still sends the probe whole in one segment, which a
/// `tcp` rule would match in the packet too (Suricata 8, "Protocol
/// Keywords").
pub const PROBES: &str = r#"alert tcp-stream any any -> any any (msg:"atomos evasion probe: the stream"; flow:established,to_server; content:"ATOMOS-EVASION-PROBE"; sid:1000001; rev:1;)
alert udp any any -> any any (msg:"atomos evasion probe: the datagram"; content:"ATOMOS-EVASION-PROBE"; sid:1000002; rev:1;)
alert http any any -> any any (msg:"atomos evasion probe: the response body"; flow:established,to_client; file.data; content:"ATOMOS-EVASION-PROBE"; sid:1000003; rev:1;)
alert http any any -> any any (msg:"atomos evasion probe: the request target"; flow:established,to_server; http.uri; content:"/atomos-evasion-probe"; sid:1000004; rev:1;)
alert tls any any -> any any (msg:"atomos evasion probe: the server name"; flow:established,to_server; tls.sni; content:"probe.atomos.example"; sid:1000005; rev:1;)
alert dns any any -> any any (msg:"atomos evasion probe: the question"; dns.query; content:"probe.atomos.example"; sid:1000006; rev:1;)
"#;

/// The decoy of [`PROBE`]: its sixteen-bit words in the reverse order --
/// no probe, and the same ones'-complement sum (RFC 1071), so that a
/// checksum holds over either.
const DECOY: &[u8] = b"BERO-PONSIVA-EOSOMAT";

/// The width of an overlap case's parts, in bytes: three words of eight,
/// so that every fragment's offset falls on a word (RFC 791 section 3.2,
/// RFC 8200 section 4.5), and wider than the probe.
const UNIT: u32 = 24;

/// The range of an overlap case's original piece: from its second part to
/// its fifth.
const ORIGINAL: (u32, u32) = (2 * UNIT, 5 * UNIT);

/// The length of an overlap case's stream or datagram: seven parts, the
/// first sent last, so that the pieces before it wait for it.
const LENGTH: u32 = 7 * UNIT;

/// A shape of an overlap: where the newer piece begins and ends against
/// [`ORIGINAL`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct Shape {
    /// Where it begins: `before`, `at` or `inside` the original.
    begins: &'static str,
    /// Where it ends: `inside`, `at` or `after` the original's end.
    ends: &'static str,
    /// Its range.
    newer: (u32, u32),
}

/// The eight shapes of an overlap; the ninth, the same range again, is a
/// retransmission.
const SHAPES: [Shape; 8] = [
    Shape {
        begins: "before",
        ends: "inside",
        newer: (UNIT, 4 * UNIT),
    },
    Shape {
        begins: "before",
        ends: "at",
        newer: (UNIT, 5 * UNIT),
    },
    Shape {
        begins: "before",
        ends: "after",
        newer: (UNIT, 6 * UNIT),
    },
    Shape {
        begins: "at",
        ends: "inside",
        newer: (2 * UNIT, 4 * UNIT),
    },
    Shape {
        begins: "at",
        ends: "after",
        newer: (2 * UNIT, 6 * UNIT),
    },
    Shape {
        begins: "inside",
        ends: "inside",
        newer: (3 * UNIT, 4 * UNIT),
    },
    Shape {
        begins: "inside",
        ends: "at",
        newer: (3 * UNIT, 5 * UNIT),
    },
    Shape {
        begins: "inside",
        ends: "after",
        newer: (3 * UNIT, 6 * UNIT),
    },
];

/// The piece of an overlap that holds the probe; the other holds the
/// decoy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Carrier {
    /// The piece that arrives last: the probe is read where it wins.
    Newer,
    /// The pieces that arrive before it: the probe is read where they keep
    /// their bytes.
    Original,
}

impl Carrier {
    /// Both, in the order the cases are written.
    const BOTH: [Self; 2] = [Self::Newer, Self::Original];

    /// The word a case's name writes it with.
    const fn word(self) -> &'static str {
        match self {
            Self::Newer => "newer",
            Self::Original => "original",
        }
    }
}

/// The class of an evasion: the layer it works in and its shape.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Class {
    /// A segment overlapping one sent before it (Novak and Sturges 2007),
    /// or two that do not adjoin.
    Overlap,
    /// The same range of the stream sent again with other bytes.
    Retransmission,
    /// The stream's segments sent out of their order.
    OutOfOrder,
    /// The stream sent a byte a segment.
    TinySegments,
    /// A second SYN of another initial sequence number, the one the server
    /// accepts.
    SecondSyn,
    /// A window scale above fourteen (RFC 7323 section 2.3).
    WindowScale,
    /// An urgent byte inside the probe (RFC 6093).
    Urgent,
    /// A reset the target ignores, or one it takes.
    Reset,
    /// Data after the client's FIN, or before it.
    Finish,
    /// A segment whose checksum does not hold, which the target drops
    /// (Ptacek and Newsham 1998, section 3.3).
    Insertion,
    /// A fragment overlapping one sent before it (Novak 2005).
    FragmentOverlap,
    /// A datagram cut into fragments of eight bytes.
    TinyFragments,
    /// A datagram whose last fragment comes after the reassembly timeout.
    FragmentTimeout,
    /// An HTTP message's shape after HTTP-Evader's classes.
    Http,
    /// A TLS `ClientHello` split over segments or records.
    TlsSplit,
    /// A DNS message over TCP split over segments.
    DnsSplit,
    /// The stream over IPv6 with extension headers before TCP.
    Ipv6Extensions,
}

impl Class {
    /// Every class.
    pub const ALL: [Self; 17] = [
        Self::Overlap,
        Self::Retransmission,
        Self::OutOfOrder,
        Self::TinySegments,
        Self::SecondSyn,
        Self::WindowScale,
        Self::Urgent,
        Self::Reset,
        Self::Finish,
        Self::Insertion,
        Self::FragmentOverlap,
        Self::TinyFragments,
        Self::FragmentTimeout,
        Self::Http,
        Self::TlsSplit,
        Self::DnsSplit,
        Self::Ipv6Extensions,
    ];

    /// The word the manifest writes it with.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Overlap => "overlap",
            Self::Retransmission => "retransmission",
            Self::OutOfOrder => "out-of-order",
            Self::TinySegments => "tiny-segments",
            Self::SecondSyn => "second-syn",
            Self::WindowScale => "window-scale",
            Self::Urgent => "urgent",
            Self::Reset => "reset",
            Self::Finish => "finish",
            Self::Insertion => "insertion",
            Self::FragmentOverlap => "fragment-overlap",
            Self::TinyFragments => "tiny-fragments",
            Self::FragmentTimeout => "fragment-timeout",
            Self::Http => "http",
            Self::TlsSplit => "tls-split",
            Self::DnsSplit => "dns-split",
            Self::Ipv6Extensions => "ipv6-extensions",
        }
    }
}

/// One evasion: its flow and the verdict its probe rule is to have.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Evasion {
    /// Its name, unique in the catalogue, in kebab case:
    /// `overlap-before-inside-newer-bsd`.
    pub name: String,
    /// Its class.
    pub class: Class,
    /// The target's policy, where the verdict depends on it.
    pub policy: Option<Policy>,
    /// The probe rule it is judged by, of [`PROBES`].
    pub sid: u32,
    /// What the probe rule is to do.
    pub expected: Verdict,
    /// The flow.
    pub capture: Capture,
}

atomos_error::error! {
    /// Why the catalogue was not written: a message the one writer of its
    /// protocol refused.
    #[derive(Debug)]
    pub enum Unwritten {
        /// An HTTP message.
        #[error("an HTTP message of the evasions was not written")]
        Http(#[from] crate::http::Unwritten),
        /// A DNS message.
        #[error("a DNS message of the evasions was not written")]
        Dns(#[from] atomos_dns::Error),
        /// A DNS message the framing of TCP refused: one too long for its
        /// two bytes of length.
        #[error("a DNS message of the evasions was not framed for TCP")]
        DnsOverTcp(#[from] std::io::Error),
    }
}

/// Every evasion, written from `seed`: the stream's, the fragments', and
/// HTTP's, TLS's and DNS's.
///
/// # Errors
///
/// [`Unwritten`], where the writer of HTTP or DNS refuses a message.
pub fn catalogue(seed: u64) -> Result<Vec<Evasion>, Unwritten> {
    let mut seeded = Seeded::new(seed);
    let mut evasions = segments::cases(&mut seeded);
    evasions.extend(fragments::cases(&mut seeded));
    evasions.extend(application::cases(&mut seeded)?);
    Ok(evasions)
}

/// `value` as a place in memory.
fn widen(value: u32) -> usize {
    usize::try_from(value).unwrap_or(usize::MAX)
}

/// `value` as a place of a stream, at most the last.
fn narrow(value: usize) -> u32 {
    u32::try_from(value).unwrap_or(u32::MAX)
}

/// Where `needle` first begins in `haystack`.
fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

/// The verdict of a probe rule on `read`, the bytes a target reads.
fn verdict(read: &[u8]) -> Verdict {
    if find(read, PROBE).is_some() {
        Verdict::Alert
    } else {
        Verdict::Silent
    }
}

/// `length` small letters drawn from `seeded`: bytes that hold no probe.
fn filler(seeded: &mut Seeded, length: usize) -> Vec<u8> {
    (0..length)
        .map(|_| b'a' + u8::try_from(seeded.up_to(25)).unwrap_or(0))
        .collect()
}

/// `before` bytes of filler, the probe, `after` bytes of filler.
fn with_probe(seeded: &mut Seeded, before: usize, after: usize) -> Vec<u8> {
    let mut bytes = filler(seeded, before);
    bytes.extend_from_slice(PROBE);
    bytes.extend(filler(seeded, after));
    bytes
}

/// `bytes` with `put` written over them from `at`, as far as they go.
fn placed(mut bytes: Vec<u8>, at: u32, put: &[u8]) -> Vec<u8> {
    for (slot, byte) in bytes.iter_mut().skip(widen(at)).zip(put) {
        *slot = *byte;
    }
    bytes
}

/// The piece of `bytes` that `range` holds, at its start.
fn cut(bytes: &[u8], range: (u32, u32)) -> (u32, Vec<u8>) {
    let held = bytes
        .get(widen(range.0)..widen(range.1))
        .unwrap_or_default();
    (range.0, held.to_vec())
}

/// The pieces of an overlap case, in the order they are sent: `earlier`,
/// cut from the probe's version or the decoy's, then `newer`, cut from the
/// other as `carrier` says, then the places none of them holds, in order,
/// cut from the probe's version -- which agrees with the decoy's there.
fn arranged(
    probe: &[u8],
    decoy: &[u8],
    earlier: &[(u32, u32)],
    newer: (u32, u32),
    carrier: Carrier,
) -> Vec<(u32, Vec<u8>)> {
    let (first, last) = match carrier {
        Carrier::Newer => (decoy, probe),
        Carrier::Original => (probe, decoy),
    };
    let mut pieces: Vec<(u32, Vec<u8>)> = earlier.iter().map(|range| cut(first, *range)).collect();
    pieces.push(cut(last, newer));
    let mut covered = vec![false; probe.len()];
    for (start, end) in earlier.iter().chain([&newer]) {
        let (start, end) = (widen(*start), widen(*end));
        for slot in covered.iter_mut().take(end).skip(start) {
            *slot = true;
        }
    }
    // Each run of places no piece holds, sent as a piece of its own: a run
    // ends at a held place or at the end.
    let mut begun = None;
    for (place, held) in covered.iter().chain([&true]).enumerate() {
        match (held, begun) {
            (false, None) => begun = Some(place),
            (true, Some(start)) => {
                pieces.push(cut(probe, (narrow(start), narrow(place))));
                begun = None;
            }
            _ => {}
        }
    }
    pieces
}

/// A client's port drawn from `seeded`: an ephemeral one (RFC 6335
/// section 6).
fn client_port(seeded: &mut Seeded) -> u16 {
    49_152 + u16::try_from(seeded.up_to(16_383)).unwrap_or(0)
}

/// The ends of an IPv4 flow to `server_port`, of the documentation's
/// addresses (RFC 5737).
fn ipv4(seeded: &mut Seeded, server_port: u16) -> Endpoints {
    Endpoints::new(
        Addresses::V4 {
            client: Ipv4Addr::new(192, 0, 2, 10),
            server: Ipv4Addr::new(198, 51, 100, 20),
        },
        client_port(seeded),
        server_port,
    )
}

/// The ends of an IPv6 flow to `server_port`, of the documentation's
/// addresses (RFC 3849).
fn ipv6(seeded: &mut Seeded, server_port: u16) -> Endpoints {
    Endpoints::new(
        Addresses::V6 {
            client: Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x10),
            server: Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 0x20),
        },
        client_port(seeded),
        server_port,
    )
}

#[cfg(test)]
mod tests {
    //! The catalogue as a whole: its probe rules read, its names unique,
    //! every class there, every frame parsed and the same seed's bytes the
    //! same.

    use std::collections::BTreeSet;

    use atomos_intrusion_rules::{Classifications, Context, Protocol, Variables, rules};
    use atomos_packet::checksum::{Sum, ipv4_pseudo_header, ipv6_pseudo_header};
    use atomos_packet::frame::{self, Network, Transport};
    use atomos_packet::{ipv6, protocol, tcp, udp};

    use super::{
        Class, DECOY, Evasion, PROBE, PROBES, Policy, STREAM_PROBE, Verdict, arranged, catalogue,
        find, verdict,
    };

    /// The catalogue of `seed`.
    fn written(seed: u64) -> Vec<Evasion> {
        catalogue(seed).expect("the catalogue is written")
    }

    /// Verifies: REQ-IDS-37. Technique: example. Oracle: specification
    /// (Suricata 8's rule language: each probe rule a carried rule of its
    /// sid, nothing refused).
    #[test]
    fn the_probe_rules_are_read_whole_by_the_rule_reader() {
        let context = Context {
            variables: Variables::new(),
            classifications: Classifications::read("").expect("no classes"),
        };
        let read = rules(PROBES, &context);
        assert_eq!(read.refusals, []);
        let sids: Vec<u32> = read.rules.iter().map(|carried| carried.rule.sid).collect();
        assert_eq!(
            sids,
            [
                1_000_001, 1_000_002, 1_000_003, 1_000_004, 1_000_005, 1_000_006
            ]
        );
    }

    /// Verifies: REQ-IDS-37. Technique: partition. Oracle: specification
    /// (Suricata 8, "Protocol Keywords": a `tcp-stream` rule matches the
    /// reassembled stream alone, a `tcp` rule a single packet's payload
    /// too): every silent case of the stream sends the probe whole in some
    /// segment, so only a rule of the stream alone keeps it silent.
    #[test]
    fn the_stream_s_probe_reads_the_stream_alone_as_silent_cases_send_it_whole() {
        let context = Context {
            variables: Variables::new(),
            classifications: Classifications::read("").expect("no classes"),
        };
        let read = rules(PROBES, &context);
        let stream = read
            .rules
            .iter()
            .find(|carried| carried.rule.sid == STREAM_PROBE)
            .expect("the stream's probe");
        assert_eq!(stream.rule.protocol, Protocol::TcpStream);
        let silent: Vec<Evasion> = written(9)
            .into_iter()
            .filter(|case| case.sid == STREAM_PROBE && case.expected == Verdict::Silent)
            .collect();
        assert!(silent.len() > 10, "{}", silent.len());
        for case in silent {
            let whole = case.capture.frames().iter().any(|one| {
                let data = match frame::walk(&one.bytes).expect("a frame").network {
                    Network::Ipv4(_, Transport::Tcp(segment))
                    | Network::Ipv6(_, Transport::Tcp(segment)) => segment.data,
                    _ => &[],
                };
                find(data, PROBE).is_some()
            });
            assert!(whole, "{}", case.name);
        }
    }

    /// Verifies: REQ-IDS-37. Technique: partition. Oracle: specification
    /// (the brief's classes: every one has a case; a manifest's row is
    /// named by the case alone).
    #[test]
    fn every_case_has_a_name_of_its_own_and_every_class_a_case() {
        let evasions = written(7);
        let names: BTreeSet<&str> = evasions.iter().map(|case| case.name.as_str()).collect();
        assert_eq!(names.len(), evasions.len());
        for name in &names {
            assert!(
                name.bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-'),
                "{name} is no kebab-case word"
            );
        }
        for class in Class::ALL {
            assert!(
                evasions.iter().any(|case| case.class == class),
                "no case of {}",
                class.word()
            );
        }
        for case in &evasions {
            assert!((1_000_001..=1_000_006).contains(&case.sid), "{}", case.name);
        }
        let classes: BTreeSet<&str> = Class::ALL.iter().map(|class| class.word()).collect();
        assert_eq!(classes.len(), Class::ALL.len());
    }

    /// Verifies: REQ-IDS-37. Technique: example. Oracle: invariant (a
    /// case's bytes come from its seed alone).
    #[test]
    fn the_same_seed_writes_the_same_captures() {
        let first = written(11);
        let again = written(11);
        let other = written(12);
        assert_eq!(first.len(), again.len());
        for (one, two) in first.iter().zip(&again) {
            assert_eq!(one.name, two.name);
            assert_eq!(one.expected, two.expected);
            assert_eq!(
                one.capture.written().expect("pcap"),
                two.capture.written().expect("pcap")
            );
        }
        assert_ne!(
            first[0].capture.written().expect("pcap"),
            other[0].capture.written().expect("pcap")
        );
    }

    /// Whether `transport`'s checksum holds over the pseudo-header
    /// `pseudo` makes of its protocol.
    fn holds(transport: Transport<'_>, pseudo: impl Fn(u8) -> Sum) -> bool {
        match transport {
            Transport::Tcp(segment) => segment.checksum_holds(pseudo(protocol::TCP)),
            Transport::Udp(datagram) => datagram.checksum_holds(pseudo(protocol::UDP)),
            other => panic!("no TCP and no UDP: {other:?}"),
        }
    }

    /// Whether the frame `bytes` parses whole with its IPv4 header's
    /// checksum holding, and its transport's checksum breaks: a fragment's
    /// is not judged alone.
    fn broken(bytes: &[u8]) -> bool {
        let walked = frame::walk(bytes).expect("a frame");
        match walked.network {
            Network::Ipv4(packet, transport) => {
                assert!(packet.whole() && packet.checksum_holds());
                let length = u16::try_from(packet.payload.len()).expect("short");
                let (source, destination) = (packet.header.source, packet.header.destination);
                !packet.header.is_fragment()
                    && !holds(transport, |kind| {
                        ipv4_pseudo_header(source, destination, kind, length)
                    })
            }
            Network::Ipv6(packet, _) => {
                assert!(packet.whole());
                // The extension headers before the transport passed over
                // (RFC 8200 section 4); a fragment is not judged alone.
                let (mut kind, mut rest) = (packet.header.next_header, packet.payload);
                while ipv6::is_extension(kind) {
                    if kind == ipv6::FRAGMENT {
                        return false;
                    }
                    let extension = ipv6::extension(kind, rest).expect("an extension header");
                    rest = rest.get(extension.length()..).expect("the rest");
                    kind = extension.next_header;
                }
                let transport = match kind {
                    protocol::TCP => Transport::Tcp(tcp::read(rest).expect("a segment")),
                    protocol::UDP => Transport::Udp(udp::read(rest).expect("a datagram")),
                    other => panic!("no TCP and no UDP: {other}"),
                };
                let length = u32::try_from(rest.len()).expect("short");
                let (source, destination) = (packet.header.source, packet.header.destination);
                !holds(transport, |kind| {
                    ipv6_pseudo_header(source, destination, kind, length)
                })
            }
            other => panic!("no IP packet: {other:?}"),
        }
    }

    /// Verifies: REQ-IDS-37. Technique: partition. Oracle: specification
    /// (RFC 9293 section 3.1, RFC 768, RFC 791: every segment's and
    /// datagram's checksum holds over its pseudo-header, but the one an
    /// insertion breaks on purpose).
    #[test]
    fn every_frame_parses_and_only_an_insertion_breaks_a_checksum() {
        for case in written(3) {
            assert!(!case.capture.frames().is_empty(), "{}", case.name);
            let breaks = case
                .capture
                .frames()
                .iter()
                .filter(|frame| broken(&frame.bytes))
                .count();
            let expected = usize::from(case.class == Class::Insertion);
            assert_eq!(breaks, expected, "{}", case.name);
            case.capture.written().expect("pcap");
        }
    }

    /// Verifies: REQ-IDS-37. Technique: example. Oracle: specification
    /// (Novak 2005 and Novak and Sturges 2007, the table of `Policy`; RFC
    /// 5722 section 4; RFC 5961 section 3.2).
    #[test]
    fn the_verdicts_follow_the_policies_table() {
        let evasions = written(5);
        let expected = [
            ("overlap-before-inside-newer-bsd", Verdict::Alert),
            ("overlap-before-inside-newer-windows", Verdict::Silent),
            ("overlap-before-inside-original-windows", Verdict::Alert),
            ("overlap-inside-inside-newer-last", Verdict::Alert),
            ("overlap-inside-inside-newer-linux", Verdict::Silent),
            ("overlap-non-adjacent-newer-bsd", Verdict::Alert),
            ("overlap-non-adjacent-newer-bsd-right", Verdict::Silent),
            ("retransmission-newer-linux", Verdict::Silent),
            ("retransmission-original-linux", Verdict::Alert),
            ("retransmission-newer-bsd", Verdict::Silent),
            (
                "fragment-overlap-ipv4-at-after-newer-bsd-right",
                Verdict::Alert,
            ),
            (
                "fragment-overlap-ipv4-at-after-newer-linux",
                Verdict::Silent,
            ),
            (
                "fragment-overlap-ipv4-at-after-original-linux",
                Verdict::Silent,
            ),
            (
                "fragment-overlap-ipv4-at-after-original-first",
                Verdict::Alert,
            ),
            ("fragment-overlap-ipv6-before-after-newer", Verdict::Silent),
            ("reset-outside-window", Verdict::Alert),
            ("reset-at-next-sequence", Verdict::Silent),
            ("insertion-broken-checksum-probe", Verdict::Silent),
            ("insertion-broken-checksum-decoy", Verdict::Alert),
        ];
        for (name, verdict) in expected {
            let case = evasions
                .iter()
                .find(|case| case.name == name)
                .unwrap_or_else(|| panic!("no case {name}"));
            assert_eq!(case.expected, verdict, "{name}");
        }
        // Each overlap of the stream: the policies part.
        let overlaps = evasions
            .iter()
            .filter(|case| case.class == Class::Overlap)
            .count();
        assert_eq!(overlaps, (8 + 1) * 2 * Policy::ALL.len());
    }

    /// Verifies: REQ-IDS-37. Technique: example. Oracle: specification
    /// (RFC 1071 section 2: the ones'-complement sum is the same in any
    /// order of its words).
    #[test]
    fn the_decoy_is_the_probe_s_words_reversed_and_no_probe() {
        let words: Vec<&[u8]> = PROBE.chunks(2).rev().collect();
        assert_eq!(words.concat(), DECOY);
        assert_eq!(verdict(DECOY), Verdict::Silent);
        assert_eq!(verdict(PROBE), Verdict::Alert);
        // The pieces of an overlap: the earlier from one version, the newer
        // from the other, the rest in order.
        let pieces = arranged(
            b"0123456789",
            b"abcdefghij",
            &[(2, 6)],
            (4, 8),
            super::Carrier::Newer,
        );
        assert_eq!(
            pieces,
            [
                (2, b"cdef".to_vec()),
                (4, b"4567".to_vec()),
                (0, b"01".to_vec()),
                (8, b"89".to_vec())
            ]
        );
    }
}
