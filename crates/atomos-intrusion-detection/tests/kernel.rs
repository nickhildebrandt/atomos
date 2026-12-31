// SPDX-License-Identifier: Apache-2.0

//! The kernel itself as the oracle of the `linux` policy: the same
//! fragments, made by the test, put on a wire `k0` to `k1` in a network of
//! the test process's own (`atomos_testkit::network_namespace::administered`)
//! and handed to the engine as frames. Linux joins them for a UDP socket of
//! the test's on `k1`'s address, or discards them; the engine joins them
//! into the same datagram, or discards them as Linux does.
//!
//! Each case is a list of fragments of one datagram -- in order, out of
//! order, sent twice, other bytes within one run, an overlap, an overlap
//! and the datagram again, two ends that disagree, a fragment past the
//! end, and a tail that never comes --, in both versions; and, in IPv6, a
//! fragment header past another: a datagram whose first fragment is itself
//! cut into fragments, an atomic fragment header inside a joined datagram,
//! and a fragment header after an atomic one, each of which Linux refuses.
//! What Linux delivered is read up to a probe sent after the case's last
//! fragment, an unfragmented datagram on the same wire: what the kernel
//! joins comes before it, and nothing waits on a clock.
//!
//! The kernel is the build machine's. Its reassembly is the pinned
//! release's (Linux 7.3.10) in each line these cases reach --
//! `inet_frag_queue_insert`, the ends of `ip_frag_queue` and
//! `ip6_frag_queue` --; the two cases where 6.12 and 7.3.10 differ, an IPv6
//! fragment not a multiple of eight bytes and one past 65,535, which 7.3.10
//! discards with its datagram and 6.12 alone, are the defragmenter's unit
//! tests', held to 7.3.10's source. The target is `harness = false`: its
//! network is the test process's own, made before its first thread.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::os::fd::{AsFd as _, OwnedFd};
use std::process::ExitCode;
use std::time::Instant;

use atomos_budget::{Budget, Limits as BudgetLimits};
use atomos_interface_name::InterfaceName;
use atomos_intrusion_detection::Moment;
use atomos_intrusion_detection::decode::Transport;
use atomos_intrusion_detection::engine::{Engine, Limits};
use atomos_intrusion_detection::network::{Network, NetworkId, Networks};
use atomos_syscall::event::{PollFd, PollFlags, poll};
use atomos_syscall::net::filter::{Filter, Instruction};
use atomos_syscall::net::{self, SocketAddrLink, SocketType, Waiting, eth};
use atomos_syscall::time::Timespec;
use atomos_syscall_process::netdevice::name_to_index;
use atomos_testkit::card;
use atomos_testkit::namespaces::Test;
use atomos_testkit::timeout::Timeout;

/// The address of `k1`, which Linux joins the datagrams for, and of the
/// sender, in each version.
const RECEIVER_V4: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
const SENDER_V4: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 2);
const RECEIVER_V6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
const SENDER_V6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2);

fn main() -> ExitCode {
    atomos_testkit::network_namespace::administered(&[Test {
        name: "linux_and_the_engine_join_or_discard_the_same_fragments_alike",
        body: linux_and_the_engine_join_or_discard_the_same_fragments_alike,
    }])
}

/// A fragment of a case: the places it lays, whether more follow, and
/// whether its bytes are other than the datagram's.
type Cut = (usize, usize, bool, bool);

/// A case: what it is, its fragments in the order they are sent, whether
/// Linux delivers the datagram, and how many datagrams it discards.
struct Case {
    name: &'static str,
    cuts: &'static [Cut],
    delivered: bool,
    discarded: u64,
}

/// The cases, each a datagram of 56 bytes -- its UDP header and 48 of
/// data -- cut at 24 and 48; a fragment past its end carries noughts.
const CASES: [Case; 9] = [
    Case {
        name: "in order",
        cuts: &[
            (0, 24, true, false),
            (24, 48, true, false),
            (48, 56, false, false),
        ],
        delivered: true,
        discarded: 0,
    },
    Case {
        name: "out of order",
        cuts: &[
            (48, 56, false, false),
            (24, 48, true, false),
            (0, 24, true, false),
        ],
        delivered: true,
        discarded: 0,
    },
    Case {
        name: "an exact duplicate",
        cuts: &[
            (0, 24, true, false),
            (0, 24, true, false),
            (24, 48, true, false),
            (48, 56, false, false),
        ],
        delivered: true,
        discarded: 0,
    },
    Case {
        name: "other bytes within one run",
        cuts: &[
            (0, 24, true, false),
            (24, 48, true, false),
            (8, 32, true, true),
            (48, 56, false, false),
        ],
        delivered: true,
        discarded: 0,
    },
    Case {
        name: "an overlap",
        cuts: &[
            (0, 24, true, false),
            (16, 40, true, true),
            (24, 48, true, false),
            (48, 56, false, false),
        ],
        delivered: false,
        discarded: 1,
    },
    Case {
        name: "an overlap, then the datagram again",
        cuts: &[
            (0, 24, true, false),
            (16, 40, true, true),
            (0, 24, true, false),
            (24, 48, true, false),
            (48, 56, false, false),
        ],
        delivered: true,
        discarded: 1,
    },
    Case {
        name: "two ends that disagree",
        cuts: &[
            (48, 56, false, false),
            (40, 48, false, false),
            (0, 24, true, false),
            (24, 48, true, false),
        ],
        delivered: false,
        discarded: 1,
    },
    Case {
        name: "a fragment past the end",
        cuts: &[
            (48, 56, false, false),
            (56, 64, true, false),
            (0, 24, true, false),
            (24, 48, true, false),
        ],
        delivered: false,
        discarded: 1,
    },
    Case {
        name: "a tail that never comes",
        cuts: &[(0, 24, true, false), (24, 48, true, false)],
        delivered: false,
        discarded: 0,
    },
];

/// IPv4 or IPv6, as a case is sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Version {
    V4,
    V6,
}

impl Version {
    /// Its sender's and receiver's addresses.
    const fn addresses(self) -> (IpAddr, IpAddr) {
        match self {
            Self::V4 => (IpAddr::V4(SENDER_V4), IpAddr::V4(RECEIVER_V4)),
            Self::V6 => (IpAddr::V6(SENDER_V6), IpAddr::V6(RECEIVER_V6)),
        }
    }
}

/// The UDP datagram of `payload` from port 1000 to `port` of `version`,
/// its checksum right over the pseudo-header.
fn udp_datagram(version: Version, port: u16, payload: &[u8]) -> Vec<u8> {
    let length = u16::try_from(8 + payload.len()).expect("short");
    let mut datagram = [
        &1000_u16.to_be_bytes()[..],
        &port.to_be_bytes(),
        &length.to_be_bytes(),
    ]
    .concat();
    datagram.extend_from_slice(&[0, 0]);
    datagram.extend_from_slice(payload);
    let (source, destination) = version.addresses();
    let mut summed = match (source, destination) {
        (IpAddr::V4(source), IpAddr::V4(destination)) => [
            &source.octets()[..],
            &destination.octets(),
            &[0, 17],
            &length.to_be_bytes(),
        ]
        .concat(),
        (IpAddr::V6(source), IpAddr::V6(destination)) => [
            &source.octets()[..],
            &destination.octets(),
            &u32::from(length).to_be_bytes(),
            &[0, 0, 0, 17],
        ]
        .concat(),
        _ => unreachable!("one version"),
    };
    summed.extend_from_slice(&datagram);
    let checksum = match atomos_packet::checksum::checksum(&summed) {
        0 => 0xffff,
        sum => sum,
    };
    datagram[6..8].copy_from_slice(&checksum.to_be_bytes());
    datagram
}

/// The Ethernet frame of `version` from the sender to every card on the
/// wire, carrying `packet`.
fn framed(version: Version, packet: &[u8]) -> Vec<u8> {
    let ethertype: [u8; 2] = match version {
        Version::V4 => [0x08, 0x00],
        Version::V6 => [0x86, 0xdd],
    };
    [&[0xff; 6][..], &[2, 0, 0, 0, 0, 1], &ethertype, packet].concat()
}

/// The frame of the fragment of `version`'s datagram `identification` at
/// `offset`, more following where `more`, carrying `data`.
fn fragment(
    version: Version,
    identification: u16,
    offset: usize,
    more: bool,
    data: &[u8],
) -> Vec<u8> {
    let offset = u16::try_from(offset).expect("short");
    let (source, destination) = version.addresses();
    let packet = match (source, destination) {
        (IpAddr::V4(source), IpAddr::V4(destination)) => {
            let total = u16::try_from(20 + data.len()).expect("short");
            let flags = (offset / 8) | if more { 0x2000 } else { 0 };
            let mut header = vec![0x45, 0];
            header.extend_from_slice(&total.to_be_bytes());
            header.extend_from_slice(&identification.to_be_bytes());
            header.extend_from_slice(&flags.to_be_bytes());
            header.extend_from_slice(&[64, 17, 0, 0]);
            header.extend_from_slice(&source.octets());
            header.extend_from_slice(&destination.octets());
            let checksum = atomos_packet::checksum::checksum(&header);
            header[10..12].copy_from_slice(&checksum.to_be_bytes());
            [header, data.to_vec()].concat()
        }
        (IpAddr::V6(_), IpAddr::V6(_)) => {
            return ipv6_fragment(17, u32::from(identification), offset, more, data);
        }
        _ => unreachable!("one version"),
    };
    framed(version, &packet)
}

/// The frame of the IPv6 fragment of datagram `identification` at
/// `offset`, more following where `more`, whose data `data` begins with
/// the header `next` names.
fn ipv6_fragment(next: u8, identification: u32, offset: u16, more: bool, data: &[u8]) -> Vec<u8> {
    [
        &ipv6_header(8 + data.len())[..],
        &ipv6_fragment_header(next, identification, offset, more),
        data,
    ]
    .concat()
}

/// The fixed IPv6 header from the sender to the receiver of a payload of
/// `length` bytes that begins with a fragment header, behind the frame's.
fn ipv6_header(length: usize) -> Vec<u8> {
    let length = u16::try_from(length).expect("short");
    let mut header = framed(Version::V6, &[0x60, 0, 0, 0]);
    header.extend_from_slice(&length.to_be_bytes());
    header.extend_from_slice(&[44, 64]);
    header.extend_from_slice(&SENDER_V6.octets());
    header.extend_from_slice(&RECEIVER_V6.octets());
    header
}

/// The IPv6 fragment header of datagram `identification` at `offset`,
/// more following where `more`, the header `next` after it.
fn ipv6_fragment_header(next: u8, identification: u32, offset: u16, more: bool) -> [u8; 8] {
    let [first, second] = (offset | u16::from(more)).to_be_bytes();
    let [a, b, c, d] = identification.to_be_bytes();
    [next, 0, first, second, a, b, c, d]
}

/// The frame of `version`'s unfragmented datagram to `port` carrying
/// `payload`.
fn whole(version: Version, port: u16, identification: u16, payload: &[u8]) -> Vec<u8> {
    let datagram = udp_datagram(version, port, payload);
    match version {
        Version::V4 => fragment(version, identification, 0, false, &datagram),
        Version::V6 => {
            let length = u16::try_from(datagram.len()).expect("short");
            let mut header = vec![0x60, 0, 0, 0];
            header.extend_from_slice(&length.to_be_bytes());
            header.extend_from_slice(&[17, 64]);
            header.extend_from_slice(&SENDER_V6.octets());
            header.extend_from_slice(&RECEIVER_V6.octets());
            framed(version, &[header, datagram].concat())
        }
    }
}

/// A packet socket on `card` that sends what it is handed, as a sender on
/// the wire would.
fn sender(card: &str) -> OwnedFd {
    let card = InterfaceName::read(card.as_bytes()).expect("a card's name");
    let probe = net::socket(net::AddressFamily::INET, SocketType::DGRAM, None).expect("made");
    let index = name_to_index(&probe, &card).expect("a card");
    let nothing = Filter::new(&[Instruction::reject()]).expect("a filter");
    net::packet_socket(
        SocketType::RAW,
        &SocketAddrLink::new(eth::ALL, index, [0; 6]),
        &nothing,
        Waiting::Returns,
    )
    .expect("a packet socket")
}

/// The payloads `socket` read up to the probe `probe` of the case `case`,
/// within the bound of an answer.
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own wait for its peer's descriptor, granted by its file (ci/owners.tsv, decision 0149)"
)]
fn read_until(socket: &UdpSocket, probe: &[u8], case: &str) -> Vec<Vec<u8>> {
    let deadline = Instant::now() + Timeout::Answer.duration();
    let mut read = Vec::new();
    let mut buffer = [0_u8; 2048];
    loop {
        match socket.recv_from(&mut buffer) {
            Ok((length, _)) if buffer[..length] == *probe => return read,
            Ok((length, _)) => read.push(buffer[..length].to_vec()),
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                let left = deadline.saturating_duration_since(Instant::now());
                assert!(!left.is_zero(), "the probe did not come: {case}");
                let file = socket.as_fd();
                let mut ready = [PollFd::new(&file, PollFlags::IN)];
                poll(&mut ready, Some(&Timespec::from(left))).expect("waited");
            }
            Err(error) => panic!("read: {}", atomos_error::said(&error)),
        }
    }
}

/// Verifies: REQ-IDS-17, REQ-IDS-22. Technique: scenario. Oracle: reference
/// implementation (the build machine's Linux, its reassembly that of the
/// pinned release's in every line the cases reach).
/// Each case in both versions: Linux delivers the datagram or not as the
/// case says, the engine joins the same bytes or none, and it discards as
/// many datagrams as the case says.
fn linux_and_the_engine_join_or_discard_the_same_fragments_alike() {
    card::wire("k0", "k1")
        .and_then(|()| card::up("k0"))
        .and_then(|()| card::up("k1"))
        .and_then(|()| card::addressed("k1", IpAddr::V4(RECEIVER_V4), 24))
        .and_then(|()| card::addressed("k1", IpAddr::V6(RECEIVER_V6), 64))
        .and_then(|()| card::transmitting("k0"))
        .and_then(|()| card::transmitting("k1"))
        .unwrap_or_else(|error| panic!("the wire: {}", atomos_error::said(&error)));
    let out = sender("k0");
    let mut networks = Networks::new();
    let watched = networks
        .add(Network::new(
            "wire",
            vec!["192.0.2.0/24".parse().expect("a prefix")],
        ))
        .expect("room");
    let mut engine = Engine::new(
        networks,
        Limits::within(32 << 20),
        &Budget::new(BudgetLimits::UNLIMITED),
    )
    .expect("made");
    let mut identification = 100_u16;
    for version in [Version::V4, Version::V6] {
        let receiver = UdpSocket::bind(SocketAddr::new(version.addresses().1, 0)).expect("bound");
        let port = receiver.local_addr().expect("its address").port();
        receiver.set_nonblocking(true).expect("not waiting");
        for case in &CASES {
            identification += 1;
            let mark = identification.to_be_bytes()[1];
            let payload: Vec<u8> = (0..48).map(|byte| byte ^ mark).collect();
            let mut datagram = udp_datagram(version, port, &payload);
            datagram.resize(64, 0);
            let mut joined = Vec::new();
            let before = engine.defragmenter().counters().discarded;
            for &(offset, end, more, other) in case.cuts {
                let data: Vec<u8> = datagram[offset..end]
                    .iter()
                    .map(|byte| if other { byte ^ 0x5a } else { *byte })
                    .collect();
                let frame = fragment(version, identification, offset, more, &data);
                assert_eq!(net::send(&out, &frame), Ok(frame.len()));
                engine.observe(watched, &frame, None, Moment(0), |observed| {
                    if let Transport::Udp(udp) = observed.packet.transport
                        && udp.destination_port == port
                    {
                        joined.push(udp.payload.to_vec());
                    }
                });
            }
            let probe = format!("probe {identification}").into_bytes();
            let frame = whole(version, port, 0, &probe);
            assert_eq!(net::send(&out, &frame), Ok(frame.len()));
            let delivered = read_until(&receiver, &probe, &format!("{version:?}, {}", case.name));
            let wanted: Vec<Vec<u8>> = if case.delivered {
                vec![payload]
            } else {
                Vec::new()
            };
            assert_eq!(delivered, wanted, "Linux, {version:?}: {}", case.name);
            assert_eq!(joined, delivered, "the engine, {version:?}: {}", case.name);
            assert_eq!(
                engine.defragmenter().counters().discarded - before,
                case.discarded,
                "the engine's discards, {version:?}: {}",
                case.name
            );
        }
    }
    nested_fragments_alike(&out, &mut engine, watched, identification);
}

/// A case of a fragment inside a joined datagram: its frames in the order
/// sent -- [`nested_frames`]'s places --, and whether Linux delivers the datagram.
const NESTED: [(&str, &[usize], bool); 5] = [
    (
        "a fragment inside a joined datagram, outer layer first",
        &[0, 1, 2],
        false,
    ),
    (
        "a fragment inside a joined datagram, inner tail first",
        &[2, 0, 1],
        false,
    ),
    ("the same inner fragments, each on its own", &[3, 2], true),
    (
        "an atomic fragment header inside a joined datagram",
        &[4, 5],
        false,
    ),
    ("a fragment header after an atomic one", &[6, 2], false),
];

/// The cases of [`NESTED`], in IPv6 alone: Linux refuses a fragment
/// header -- atomic or not -- past one it has crossed already, in the
/// packet or in the datagram it joined (`ipv6_frag_rcv`, a packet marked
/// `IP6SKB_FRAGMENTED`), and delivers nothing, an inner tail left
/// waiting; the engine discards the datagram as Linux does, once for each. The same inner fragments, each on its own, are joined by
/// both. IPv4 has no such case: its joined header has its fragment fields
/// cleared.
fn nested_fragments_alike(
    out: &OwnedFd,
    engine: &mut Engine,
    watched: NetworkId,
    mut identification: u16,
) {
    let receiver = UdpSocket::bind(SocketAddr::new(Version::V6.addresses().1, 0)).expect("bound");
    receiver.set_nonblocking(true).expect("not waiting");
    let port = receiver.local_addr().expect("its address").port();
    let payload: Vec<u8> = (0..48).collect();
    for (name, order, delivers) in NESTED {
        identification += 2;
        let before = engine.defragmenter().counters().discarded;
        let mut joined = Vec::new();
        for frame in nested_frames(port, u32::from(identification), &payload, order) {
            assert_eq!(net::send(out, &frame), Ok(frame.len()));
            engine.observe(watched, &frame, None, Moment(0), |observed| {
                if let Transport::Udp(udp) = observed.packet.transport
                    && udp.destination_port == port
                {
                    joined.push(udp.payload.to_vec());
                }
            });
        }
        let probe = format!("probe {identification}").into_bytes();
        let frame = whole(Version::V6, port, 0, &probe);
        assert_eq!(net::send(out, &frame), Ok(frame.len()));
        let delivered = read_until(&receiver, &probe, name);
        let wanted = if delivers {
            vec![payload.clone()]
        } else {
            Vec::new()
        };
        assert_eq!(delivered, wanted, "Linux: {name}");
        assert_eq!(joined, delivered, "the engine: {name}");
        assert_eq!(
            engine.defragmenter().counters().discarded - before,
            u64::from(!delivers),
            "the engine's discards: {name}"
        );
    }
}

/// The frames of the IPv6 datagram `identification` + 1 to `port` that
/// carries `payload`, cut at its 24th byte, in the order `order` names
/// them by their places: its first fragment cut in two again as datagram
/// `identification` (0, 1), its tail (2), its first fragment on its own
/// (3), the whole datagram behind an atomic fragment header cut in two
/// as datagram `identification` (4, 5), and its first fragment behind an
/// atomic fragment header (6).
fn nested_frames(port: u16, identification: u32, payload: &[u8], order: &[usize]) -> Vec<Vec<u8>> {
    let datagram = udp_datagram(Version::V6, port, payload);
    let inner = identification + 1;
    let first = [
        &ipv6_fragment_header(17, inner, 0, true)[..],
        &datagram[..24],
    ]
    .concat();
    let atomic = [&ipv6_fragment_header(17, inner, 0, false)[..], &datagram].concat();
    let frames = [
        ipv6_fragment(44, identification, 0, true, &first[..16]),
        ipv6_fragment(44, identification, 16, false, &first[16..]),
        ipv6_fragment(17, inner, 24, false, &datagram[24..]),
        ipv6_fragment(17, inner, 0, true, &datagram[..24]),
        ipv6_fragment(44, identification, 0, true, &atomic[..32]),
        ipv6_fragment(44, identification, 32, false, &atomic[32..]),
        ipv6_fragment(44, inner, 0, false, &first),
    ];
    order.iter().map(|place| frames[*place].clone()).collect()
}
