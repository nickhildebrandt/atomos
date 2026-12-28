// SPDX-License-Identifier: Apache-2.0

//! The sockets' diagnostics written and read as the kernel lays them out
//! (`linux/inet_diag.h`, `linux/unix_diag.h`, `linux/packet_diag.h`,
//! `linux/sock_diag.h`): the requests, each family's socket with its
//! attributes, the families refused, and the numbers held to the C
//! library's; a module of its own beside the codec it holds.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use proptest::prelude::{any, prop_assert_eq, proptest};

use super::{
    Asked, BY_FAMILY, CLOSE, Diagnosis, Family, InetRequest, InetSocket, KernelSocket, LISTEN,
    NO_COOKIE, PacketSocket, SocketId, Transport, UnixName, UnixSocket, protocol, state_name,
};
use crate::attributes::{Malformed, Writer};
use crate::flags::{DUMP, MULTIPART};
use crate::{Buffer, Error, Heard, Payload, Readable, Requests, family, frame};

/// The bytes `payload` is written as after the netlink header.
fn written(payload: &impl Payload) -> Vec<u8> {
    let mut bytes = Buffer::new();
    payload.write(&mut bytes);
    assert_eq!(payload.message_type(), BY_FAMILY, "SOCK_DIAG_BY_FAMILY");
    bytes.into_vec()
}

/// An attribute, `nlattr`, padded to four.
fn attribute(kind: u16, value: &[u8]) -> Vec<u8> {
    let mut writer = Writer::new();
    writer.put(kind, value);
    writer.bytes().expect("written").into_vec()
}

/// `struct inet_diag_msg` as `sock_diag(7)` lays it out: the family, state,
/// timer and retransmits; the socket's id -- the ports and addresses in
/// the network's order, the device and the cookie --; then expiry, the
/// queues, the user and the inode; then `attributes`.
fn inet_message(
    state: u8,
    (local, remote): (SocketAddr, SocketAddr),
    (device, uid, inode): (u32, u32, u32),
    attributes: &[Vec<u8>],
) -> Vec<u8> {
    let family = if local.is_ipv4() {
        family::INET
    } else {
        family::INET6
    };
    let mut payload = vec![family, state, 0, 0];
    payload.extend(local.port().to_be_bytes());
    payload.extend(remote.port().to_be_bytes());
    for address in [local.ip(), remote.ip()] {
        let mut octets = [0_u8; 16];
        match address {
            IpAddr::V4(address) => octets[..4].copy_from_slice(&address.octets()),
            IpAddr::V6(address) => octets.copy_from_slice(&address.octets()),
        }
        payload.extend(octets);
    }
    payload.extend(device.to_ne_bytes());
    payload.extend(NO_COOKIE);
    for word in [0_u32, 0, 128, uid, inode] {
        payload.extend(word.to_ne_bytes());
    }
    payload.extend(attributes.concat());
    payload
}

/// `struct unix_diag_msg`: the family, the type, the state, padding, the
/// inode and the cookie; then `attributes`.
fn unix_message(kind: u8, state: u8, inode: u32, attributes: &[Vec<u8>]) -> Vec<u8> {
    let mut payload = vec![family::UNIX, kind, state, 0];
    payload.extend(inode.to_ne_bytes());
    payload.extend(NO_COOKIE);
    payload.extend(attributes.concat());
    payload
}

/// `struct packet_diag_msg`: the family, the type, the protocol in the
/// host's order, the inode and the cookie; then `attributes`.
fn packet_message(kind: u8, protocol: u16, inode: u32, attributes: &[Vec<u8>]) -> Vec<u8> {
    let mut payload = vec![family::PACKET, kind];
    payload.extend(protocol.to_ne_bytes());
    payload.extend(inode.to_ne_bytes());
    payload.extend(NO_COOKIE);
    payload.extend(attributes.concat());
    payload
}

/// `packet_diag_info`, its device first, then five more words.
fn packet_information(device: u32) -> Vec<u8> {
    let mut information = device.to_ne_bytes().to_vec();
    information.resize(24, 0);
    information
}

/// The sockets `asked`'s answer reads of `payloads`, each a message of
/// request 1, part of its dump, in one datagram; and what was heard.
fn read(asked: Asked, payloads: &[Vec<u8>]) -> (Result<Heard, Error>, Vec<KernelSocket>) {
    let request = Requests::default().framed(&asked, DUMP);
    let datagram: Vec<u8> = payloads
        .iter()
        .flat_map(|payload| frame(BY_FAMILY, MULTIPART, request.sequence(), payload))
        .collect();
    let mut answer = request.answer();
    let mut found = Vec::new();
    let heard = answer.read(&datagram, |message: Diagnosis| {
        found.extend(asked.socket(&message));
    });
    (heard, found)
}

fn address(text: &str) -> SocketAddr {
    text.parse().expect("an address")
}

/// Verifies: REQ-NETLINK-31, REQ-NETLINK-8. Technique: partition. Oracle: specification.
/// `struct inet_diag_req_v2` as `linux/inet_diag.h` lays it out: family,
/// protocol, extensions, a byte of padding, the states, then the socket's
/// identity -- ports and addresses in network byte order, an IPv4 address
/// in the first four of sixteen bytes, the link and the cookie.
#[test]
fn a_request_is_written_as_the_kernel_lays_it_out() {
    let request = InetRequest {
        family: family::INET,
        protocol: protocol::TCP,
        extensions: 0,
        states: 1 << LISTEN,
        id: SocketId {
            source_port: 0x1234,
            destination_port: 80,
            source: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            destination: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            interface: 3,
            cookie: NO_COOKIE,
        },
    };
    let bytes = written(&request);
    assert_eq!(bytes.len(), 56, "sizeof(struct inet_diag_req_v2)");
    assert_eq!(bytes[..4], [2, 6, 0, 0]);
    assert_eq!(bytes[4..8], 1024_u32.to_ne_bytes());
    assert_eq!(bytes[8..12], [0x12, 0x34, 0, 80]);
    assert_eq!(
        bytes[12..28],
        [192, 0, 2, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
    );
    assert_eq!(bytes[28..44], [0; 16]);
    assert_eq!(bytes[44..48], 3_u32.to_ne_bytes());
    assert_eq!(bytes[48..], [0xff; 8]);
}

/// Verifies: REQ-NETLINK-10. Technique: partition. Oracle: specification.
/// `sock_diag(7)`'s `inet_diag_req_v2` -- family, protocol, extensions,
/// padding, the states, then a socket id of nought but a cookie of
/// `INET_DIAG_NOCOOKIE` --; `unix_diag_req` -- family, protocol, padding,
/// the states, the inode, what is shown, the cookie --; and
/// `linux/packet_diag.h`'s `packet_diag_req`.
#[test]
fn each_dump_asks_its_family_every_state_and_no_one_socket() {
    let cases = [
        (Asked::Inet(Family::V4, Transport::Tcp), 2, 6),
        (Asked::Inet(Family::V6, Transport::Tcp), 10, 6),
        (Asked::Inet(Family::V4, Transport::Udp), 2, 17),
        (Asked::Inet(Family::V6, Transport::Udp), 10, 17),
        (Asked::Inet(Family::V4, Transport::Raw), 2, 255),
        (Asked::Inet(Family::V6, Transport::Raw), 10, 255),
    ];
    for (asked, family, protocol) in cases {
        let bytes = written(&asked);
        assert_eq!(bytes.len(), 56, "{asked:?}");
        assert_eq!(bytes[..4], [family, protocol, 0, 0], "{asked:?}");
        assert_eq!(bytes[4..8], u32::MAX.to_ne_bytes(), "every state");
        assert_eq!(bytes[8..48], [0; 40], "no port, address or device");
        assert_eq!(bytes[48..56], [0xff; 8], "no cookie");
    }
    let unix = written(&Asked::Unix);
    assert_eq!(unix.len(), 24);
    assert_eq!(unix[..4], [1, 0, 0, 0]);
    assert_eq!(unix[4..8], u32::MAX.to_ne_bytes(), "every state");
    assert_eq!(unix[8..12], 0_u32.to_ne_bytes(), "no inode");
    // UDIAG_SHOW_NAME, UDIAG_SHOW_PEER and UDIAG_SHOW_UID.
    assert_eq!(unix[12..16], (0x01_u32 | 0x04 | 0x40).to_ne_bytes());
    assert_eq!(unix[16..24], [0xff; 8], "no cookie");
    let packet = written(&Asked::Packet);
    assert_eq!(packet.len(), 20);
    assert_eq!(
        packet[..8],
        [17, 0, 0, 0, 0, 0, 0, 0],
        "no protocol, no inode"
    );
    assert_eq!(packet[8..12], 1_u32.to_ne_bytes(), "PACKET_SHOW_INFO");
    assert_eq!(packet[12..20], [0xff; 8], "no cookie");
    assert_eq!(Asked::EVERY.len(), 8);
    for (at, asked) in Asked::EVERY.iter().enumerate() {
        assert!(!Asked::EVERY[at + 1..].contains(asked), "each dump once");
    }
}

/// Verifies: REQ-NETLINK-31, REQ-NETLINK-8. Technique: partition. Oracle: specification.
/// The numbers are the kernel's: `AF_UNIX`, `AF_INET`, `AF_INET6` and
/// `AF_PACKET`, `IPPROTO_TCP`, `IPPROTO_UDP` and `IPPROTO_RAW` as the C
/// library says them, `NETLINK_SOCK_DIAG`'s request type
/// (`SOCK_DIAG_BY_FAMILY`, 20, `linux/sock_diag.h`), and the TCP states of
/// `include/net/tcp_states.h`, held to the kernel by its answers
/// (`tests/kernel.rs`, the differential with `ss`).
#[test]
fn the_families_and_protocols_are_the_kernel_s() {
    let byte = |constant: libc::c_int| u8::try_from(constant).expect("a byte");
    assert_eq!(family::UNIX, byte(libc::AF_UNIX));
    assert_eq!(family::INET, byte(libc::AF_INET));
    assert_eq!(family::INET6, byte(libc::AF_INET6));
    assert_eq!(family::PACKET, byte(libc::AF_PACKET));
    assert_eq!(protocol::TCP, byte(libc::IPPROTO_TCP));
    assert_eq!(protocol::UDP, byte(libc::IPPROTO_UDP));
    assert_eq!(protocol::RAW, byte(libc::IPPROTO_RAW));
    assert_eq!(BY_FAMILY, 20);
    assert_eq!((state_name(LISTEN), state_name(CLOSE)), ("LISTEN", "CLOSE"));
}

/// Verifies: REQ-NETLINK-10, REQ-NETLINK-31. Technique: partition. Oracle: specification.
/// An internet socket is read with every fact the kernel said, its
/// attributes kept as the kernel wrote them.
#[test]
fn an_internet_socket_is_read_with_every_fact_the_kernel_said() {
    // A listener of IPv6 alone, bound to device 3, made in control group
    // 4242; the cgroup's attribute as `nla_put_u64_64bit` writes it, with
    // the padding attribute (`INET_DIAG_PAD`) before it, and an attribute
    // no reader knows.
    let attributes = [
        attribute(11, &[1]),
        attribute(14, &[]),
        attribute(21, &4242_u64.to_ne_bytes()),
        attribute(0x7ff0, &[9, 9]),
    ];
    let listener = inet_message(
        10,
        (address("[::]:22"), address("[::]:0")),
        (3, 0, 77),
        &attributes,
    );
    let (heard, found) = read(
        Asked::Inet(Family::V6, Transport::Tcp),
        std::slice::from_ref(&listener),
    );
    assert_eq!(heard.expect("read"), Heard::Continues);
    assert_eq!(
        found,
        [KernelSocket::Inet(
            Transport::Tcp,
            InetSocket {
                local: address("[::]:22"),
                remote: address("[::]:0"),
                state: 10,
                device: 3,
                v6only: true,
                cgroup: Some(4242),
                uid: 0,
                inode: 77,
            }
        )]
    );
    let Ok(Diagnosis::Inet {
        attributes: kept, ..
    }) = Diagnosis::read(BY_FAMILY, &listener)
    else {
        panic!("an internet socket");
    };
    assert_eq!(kept, attributes.concat(), "kept as the kernel wrote them");
    // A connection of IPv4's, of user 1000, said without a control group;
    // one said IPv6's alone is not, being IPv4's.
    let connection = inet_message(
        1,
        (address("192.0.2.1:40000"), address("198.51.100.7:443")),
        (0, 1000, 78),
        &[attribute(11, &[1])],
    );
    let (_, found) = read(Asked::Inet(Family::V4, Transport::Udp), &[connection]);
    let KernelSocket::Inet(transport, socket) = &found[0] else {
        panic!("an internet socket: {found:?}");
    };
    assert_eq!(*transport, Transport::Udp, "the transport asked");
    assert_eq!(socket.remote, address("198.51.100.7:443"));
    assert_eq!((socket.state, socket.uid, socket.inode), (1, 1000, 78));
    assert!(!socket.v6only);
    assert_eq!(socket.cgroup, None);
}

/// Verifies: REQ-NETLINK-10. Technique: partition. Oracle: specification.
#[test]
fn a_unix_socket_is_read_with_its_name_its_peer_and_its_user() {
    // A path is said with its NUL where the binder counted it, an abstract
    // name after its leading one (`sk_diag_dump_name`).
    let payloads = [
        unix_message(
            1,
            10,
            5,
            &[
                attribute(0, b"/run/dbus/system_bus_socket\0"),
                attribute(7, &0_u32.to_ne_bytes()),
            ],
        ),
        unix_message(
            2,
            1,
            6,
            &[
                attribute(0, b"\0/org/atomos/x"),
                attribute(2, &5_u32.to_ne_bytes()),
            ],
        ),
        unix_message(5, 7, 7, &[attribute(0, b"/run/uncounted")]),
        unix_message(5, 7, 8, &[]),
    ];
    let (_, found) = read(Asked::Unix, &payloads);
    let socket = |kind, state, name, peer, uid, inode| {
        KernelSocket::Unix(UnixSocket {
            kind,
            state,
            name,
            peer,
            uid,
            inode,
        })
    };
    assert_eq!(
        found,
        [
            socket(
                1,
                10,
                Some(UnixName::Path(b"/run/dbus/system_bus_socket".to_vec())),
                None,
                Some(0),
                5
            ),
            socket(
                2,
                1,
                Some(UnixName::Abstract(b"/org/atomos/x".to_vec())),
                Some(5),
                None,
                6
            ),
            socket(
                5,
                7,
                Some(UnixName::Path(b"/run/uncounted".to_vec())),
                None,
                None,
                7
            ),
            socket(5, 7, None, None, None, 8),
        ]
    );
    assert_eq!(found[3].inode(), 8);
}

/// Verifies: REQ-NETLINK-10. Technique: partition. Oracle: specification.
/// `linux/packet_diag.h`: `packet_diag_info` (its device first, then five
/// more words), the user; an attribute of no kind read here
/// (`PACKET_DIAG_MCLIST`) passed over and kept.
#[test]
fn a_packet_socket_is_read_with_its_device_and_its_user() {
    let payloads = [
        packet_message(
            3,
            0x0800,
            9,
            &[
                attribute(0, &packet_information(2)),
                attribute(1, &[1, 2, 3, 4]),
                attribute(5, &0_u32.to_ne_bytes()),
            ],
        ),
        packet_message(2, 3, 10, &[]),
    ];
    let (heard, found) = read(Asked::Packet, &payloads);
    assert_eq!(heard.expect("read"), Heard::Continues);
    assert_eq!(
        found,
        [
            KernelSocket::Packet(PacketSocket {
                kind: 3,
                protocol: 0x0800,
                device: Some(2),
                uid: Some(0),
                inode: 9,
            }),
            KernelSocket::Packet(PacketSocket {
                kind: 2,
                protocol: 3,
                device: None,
                uid: None,
                inode: 10,
            }),
        ]
    );
}

/// Verifies: REQ-NETLINK-10. Technique: partition. Oracle: specification.
/// A message of another family than asked is no socket of the dump, and no
/// error.
#[test]
fn a_message_of_another_family_than_asked_is_no_socket_of_the_dump() {
    let unix = unix_message(1, 10, 5, &[]);
    let (heard, found) = read(Asked::Inet(Family::V4, Transport::Tcp), &[unix]);
    assert_eq!(heard.expect("read"), Heard::Continues);
    assert_eq!(found, Vec::new());
    let inet = inet_message(
        10,
        (address("0.0.0.0:22"), address("0.0.0.0:0")),
        (0, 0, 1),
        &[],
    );
    assert_eq!(read(Asked::Unix, std::slice::from_ref(&inet)).1, Vec::new());
    assert_eq!(read(Asked::Packet, &[inet]).1, Vec::new());
    let packet = packet_message(3, 3, 1, &[]);
    assert_eq!(read(Asked::Unix, &[packet]).1, Vec::new());
}

/// Verifies: REQ-NETLINK-4, REQ-NETLINK-8. Technique: boundary. Oracle: specification.
/// A message of another type, nothing at all, a socket of no family
/// (`AF_UNSPEC`) or of one the diagnostics have no reader of
/// (`AF_NETLINK`), a message shorter than its family's header, attributes
/// that overrun, and a value of another size than the kernel writes -- a
/// whether of IPv6 alone, a control group, a peer, a packet socket's
/// information -- are refused, and refuse the answer.
#[test]
fn a_message_that_is_no_socket_is_refused() {
    let socket = inet_message(
        10,
        (address("127.0.0.1:80"), address("0.0.0.0:0")),
        (0, 1000, 4711),
        &[],
    );
    assert_eq!(Diagnosis::read(BY_FAMILY + 1, &socket), Err(Malformed));
    assert_eq!(Diagnosis::read(BY_FAMILY, &[]), Err(Malformed));
    assert_eq!(
        Diagnosis::read(BY_FAMILY, &[0; 72]),
        Err(Malformed),
        "AF_UNSPEC"
    );
    let mut netlink = packet_message(3, 3, 1, &[]);
    netlink[0] = 16;
    let mut short_packet = packet_message(3, 3, 1, &[]);
    short_packet.truncate(15);
    let refused = [
        netlink,
        socket[..71].to_vec(),
        [socket.clone(), vec![9, 0, 1, 0]].concat(),
        [socket.clone(), attribute(11, &[1, 0, 0, 0])].concat(),
        [socket, attribute(21, &[1, 2, 3])].concat(),
        unix_message(1, 1, 1, &[])[..15].to_vec(),
        unix_message(1, 1, 1, &[attribute(2, &[1, 2])]),
        short_packet,
        packet_message(3, 3, 1, &[attribute(0, &[1, 2])]),
        packet_message(3, 3, 1, &[attribute(5, &[1])]),
    ];
    for payload in refused {
        assert_eq!(
            Diagnosis::read(BY_FAMILY, &payload),
            Err(Malformed),
            "{payload:?}"
        );
        let (heard, found) = read(Asked::Packet, &[payload]);
        assert!(matches!(heard, Err(Error::Undecodable)));
        assert_eq!(found, Vec::new());
    }
}

/// Verifies: REQ-NETLINK-10. Technique: boundary. Oracle: specification.
/// `include/net/tcp_states.h`, from `TCP_ESTABLISHED` (1) to
/// `TCP_BOUND_INACTIVE` (13); nought and fourteen are none of them.
#[test]
fn every_state_the_kernel_has_is_named_and_none_other() {
    let named: Vec<&str> = (0..=14).map(state_name).collect();
    assert_eq!(
        named,
        [
            "UNKNOWN",
            "ESTABLISHED",
            "SYN_SENT",
            "SYN_RECV",
            "FIN_WAIT1",
            "FIN_WAIT2",
            "TIME_WAIT",
            "CLOSE",
            "CLOSE_WAIT",
            "LAST_ACK",
            "LISTEN",
            "CLOSING",
            "NEW_SYN_RECV",
            "BOUND_INACTIVE",
            "UNKNOWN",
        ]
    );
}

/// Verifies: REQ-NETLINK-10. Technique: example (the property test's unit
/// twin, which coverage runs where it skips property tests). Oracle:
/// relation -- an internet socket of either family and a packet socket,
/// written as the kernel writes them, are read back as they were written.
#[test]
fn a_socket_written_as_the_kernel_writes_it_is_read_back() {
    let six = inet_message(
        1,
        (address("[2001:db8::1]:443"), address("[2001:db8::2]:50000")),
        (2, 1000, 4242),
        &[attribute(11, &[0])],
    );
    let Ok(Diagnosis::Inet { socket, .. }) = Diagnosis::read(BY_FAMILY, &six) else {
        panic!("an internet socket");
    };
    assert_eq!(
        (socket.local.ip(), socket.remote.port(), socket.device),
        (
            IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
            50_000,
            2
        )
    );
    for (device, uid) in [(Some(3), Some(1000)), (None, None)] {
        let mut attributes = Vec::new();
        if let Some(device) = device {
            attributes.push(attribute(0, &packet_information(device)));
        }
        if let Some(uid) = uid {
            attributes.push(attribute(5, &u32::to_ne_bytes(uid)));
        }
        let (heard, found) = read(Asked::Packet, &[packet_message(3, 3, 4242, &attributes)]);
        assert_eq!(heard.expect("read"), Heard::Continues);
        assert_eq!(
            found,
            [KernelSocket::Packet(PacketSocket {
                kind: 3,
                protocol: 3,
                device,
                uid,
                inode: 4242,
            })]
        );
    }
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-NETLINK-8, REQ-NETLINK-10. Technique: property. Oracle: relation.
    /// Property: an internet socket written as the kernel writes it reads
    /// back as itself, of either family.
    #[test]
    fn an_internet_socket_written_reads_back_as_itself(
        six in any::<bool>(),
        header in any::<(u8, u16, u16, u32)>(),
        numbers in any::<(u32, u32, bool)>(),
        addresses in any::<([u8; 16], [u8; 16])>(),
        cgroup in proptest::option::of(any::<u64>()),
    ) {
        let (state, local_port, remote_port, device) = header;
        let (uid, inode, only) = numbers;
        let address = |bytes: [u8; 16]| if six {
            IpAddr::V6(Ipv6Addr::from(bytes))
        } else {
            IpAddr::V4(Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]))
        };
        let local = SocketAddr::new(address(addresses.0), local_port);
        let remote = SocketAddr::new(address(addresses.1), remote_port);
        let mut attributes = vec![attribute(11, &[u8::from(only)])];
        attributes.extend(cgroup.map(|cgroup| attribute(21, &cgroup.to_ne_bytes())));
        let payload = inet_message(state, (local, remote), (device, uid, inode), &attributes);
        prop_assert_eq!(
            Diagnosis::read(BY_FAMILY, &payload),
            Ok(Diagnosis::Inet {
                socket: InetSocket {
                    local,
                    remote,
                    state,
                    device,
                    v6only: only && six,
                    cgroup,
                    uid,
                    inode,
                },
                attributes: attributes.concat(),
            })
        );
    }

    /// Verifies: REQ-NETLINK-10. Technique: property. Oracle: relation.
    /// Property: a packet socket written as the kernel writes it is read
    /// back as it was written.
    #[test]
    fn a_packet_socket_written_is_read_back(
        kind in any::<u8>(),
        protocol in any::<u16>(),
        inode in any::<u32>(),
        device in proptest::option::of(any::<u32>()),
        uid in proptest::option::of(any::<u32>()),
    ) {
        let mut attributes = Vec::new();
        attributes.extend(device.map(|device| attribute(0, &packet_information(device))));
        attributes.extend(uid.map(|uid| attribute(5, &uid.to_ne_bytes())));
        let (heard, found) =
            read(Asked::Packet, &[packet_message(kind, protocol, inode, &attributes)]);
        prop_assert_eq!(heard.expect("read"), Heard::Continues);
        prop_assert_eq!(
            found,
            vec![KernelSocket::Packet(PacketSocket { kind, protocol, device, uid, inode })]
        );
    }

    /// Verifies: REQ-NETLINK-4. Technique: property. Oracle: invariant.
    /// Property: any bytes are read as a socket or refused, by every dump,
    /// never a panic.
    #[test]
    fn any_bytes_are_read_as_a_socket_or_refused(
        bytes in proptest::collection::vec(any::<u8>(), 0..200),
    ) {
        let _ = Diagnosis::read(BY_FAMILY, &bytes);
        for asked in Asked::EVERY {
            let _ = read(asked, std::slice::from_ref(&bytes));
        }
    }
}
