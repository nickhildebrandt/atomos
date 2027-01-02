// SPDX-License-Identifier: MIT OR Apache-2.0

//! `atomos_syscall::net` -- its sockets, `netdevice` and `sockopt` -- in a
//! process of its own: sockets refused without a capability, a network
//! namespace of the child's with its own loopback, a list of cards refused
//! where no descriptor may be opened, a peer outside the reader's PID
//! namespace; the packet sockets of a DHCP client, an ARP probe and a
//! PPPoE discovery, each hearing its one card, and the steps the kernel
//! refuses them; and a socket bound to a card by its whole name, as the
//! one reader of a card's name took it, and bound a second time only with
//! `CAP_NET_RAW`.

use std::net::{Ipv4Addr, SocketAddrV4};
use std::os::fd::{AsFd as _, OwnedFd};
use std::os::unix::net::UnixStream;

use atomos_error::said;
use atomos_interface_name::InterfaceName;
use atomos_syscall::event::{PollFd, PollFlags, poll};
use atomos_syscall::fs::{OFlags, fcntl_getfl};
use atomos_syscall::io::{FdFlags, fcntl_getfd, take_inherited};
use atomos_syscall::net::filter::{Filter, Instruction, Size, attach_and_lock};
use atomos_syscall::net::netdevice::interfaces;
use atomos_syscall::net::sockopt::{
    set_socket_bindtodevice, set_socket_broadcast, socket_peercred,
};
use atomos_syscall::net::{
    AddressFamily, RecvFlags, SocketAddrLink, SocketAddrVsock, SocketType, Waiting, bind, eth,
    getsockname, ipproto, packet_socket, recv, recvfrom, send, sendto, socket,
};
use atomos_syscall::time::Timespec;
use atomos_syscall_process::Errno;
use atomos_syscall_process::limit::{Resource, Rlimit, getrlimit, setrlimit};
use atomos_syscall_process::netdevice::{InterfaceFlags, interface_flags, name_to_index};
use atomos_syscall_process::thread::{UnshareFlags, unshare};
use atomos_test_harness::Failed;
use atomos_testkit::timeout::Timeout;

use crate::thread::{in_namespaces, without_capabilities};
use crate::{Part, Start, Test, check, ran, wire};

/// The variable a child names the socket it hands its own child by.
const PEER: &str = "ATOMOS_SYSCALL_TEST_PEER";

/// The topic's tests.
pub(crate) const TESTS: &[Test] = &[
    Test {
        name: "a_raw_socket_is_refused_without_its_capability",
        body: a_raw_socket_is_refused_without_its_capability,
    },
    Test {
        name: "a_packet_socket_in_a_network_of_its_own_hears_its_loopback",
        body: a_packet_socket_in_a_network_of_its_own_hears_its_loopback,
    },
    Test {
        name: "a_packet_socket_is_bound_to_a_card_by_its_link_address_and_sends_on_it",
        body: a_packet_socket_is_bound_to_a_card_by_its_link_address_and_sends_on_it,
    },
    Test {
        name: "a_namespace_of_its_own_lists_its_own_loopback_alone_and_down",
        body: a_namespace_of_its_own_lists_its_own_loopback_alone_and_down,
    },
    Test {
        name: "no_list_is_made_where_no_descriptor_may_be_opened",
        body: no_list_is_made_where_no_descriptor_may_be_opened,
    },
    Test {
        name: "a_peer_outside_the_reader_s_pid_namespace_is_still_its_user",
        body: a_peer_outside_the_reader_s_pid_namespace_is_still_its_user,
    },
    Test {
        name: "an_unmapped_peer_is_the_overflow_user_to_both_readers",
        body: an_unmapped_peer_is_the_overflow_user_to_both_readers,
    },
    Test {
        name: "a_dhcp_discovery_an_arp_probe_and_a_padi_leave_by_one_card_which_alone_is_heard",
        body: a_dhcp_discovery_an_arp_probe_and_a_padi_leave_by_one_card_which_alone_is_heard,
    },
    Test {
        name: "a_packet_socket_for_a_link_is_refused_as_the_kernel_refuses_its_steps",
        body: a_packet_socket_for_a_link_is_refused_as_the_kernel_refuses_its_steps,
    },
    Test {
        name: "a_socket_is_bound_to_a_card_by_its_whole_longest_name_and_unbound_again",
        body: a_socket_is_bound_to_a_card_by_its_whole_longest_name_and_unbound_again,
    },
    Test {
        name: "a_second_binding_needs_cap_net_raw",
        body: a_second_binding_needs_cap_net_raw,
    },
    Test {
        name: "a_card_in_an_operational_state_unknown_is_called_running",
        body: a_card_in_an_operational_state_unknown_is_called_running,
    },
    Test {
        name: "a_vsock_port_below_1024_is_refused_without_the_capability",
        body: a_vsock_port_below_1024_is_refused_without_the_capability,
    },
    Test {
        name: "the_kernel_s_announcement_is_read_and_a_process_s_refused",
        body: the_kernel_s_announcement_is_read_and_a_process_s_refused,
    },
];

/// The topic's child parts.
pub(crate) const PARTS: &[Part] = &[
    Part {
        name: "unmapped_peer",
        run: unmapped_peer,
    },
    Part {
        name: "raw_socket_refused",
        run: raw_socket_refused,
    },
    Part {
        name: "loopback_heard",
        run: loopback_heard,
    },
    Part {
        name: "card_bound",
        run: card_bound,
    },
    Part {
        name: "own_loopback_listed",
        run: own_loopback_listed,
    },
    Part {
        name: "no_list_without_descriptors",
        run: no_list_without_descriptors,
    },
    Part {
        name: "peer_in_namespaces",
        run: peer_in_namespaces,
    },
    Part {
        name: "peer_unseen",
        run: peer_unseen,
    },
    Part {
        name: "one_card_heard",
        run: one_card_heard,
    },
    Part {
        name: "unknown_state_running",
        run: unknown_state_running,
    },
    Part {
        name: "packet_socket_unprivileged",
        run: packet_socket_unprivileged,
    },
    Part {
        name: "packet_socket_steps",
        run: packet_socket_steps,
    },
    Part {
        name: "whole_name_bound",
        run: whole_name_bound,
    },
    Part {
        name: "bound_once",
        run: bound_once,
    },
    Part {
        name: "vsock_reserved_refused",
        run: vsock_reserved_refused,
    },
    Part {
        name: "announcements_judged_by_sender",
        run: announcements_judged_by_sender,
    },
];

/// Technique: partition (an announcement the kernel sent, a datagram a
/// process sent to the kernel's group). Oracle: specification --
/// netlink(7): a message the kernel sends carries the port nought, one a
/// process sends its own; in a network namespace of a user namespace of
/// its own the child holds `CAP_NET_ADMIN` and may send to the kernel's
/// group of `NETLINK_KOBJECT_UEVENT`, as any user may make such a
/// namespace -- so the kernel's announcements of the cards the child makes
/// are read, and the child's own, in the kernel's form, refused by its port.
/// Where they overran the socket's receive queue, the loss is said once
/// and the first card's announcement is read after it (netlink(7),
/// `ENOBUFS`).
///
/// Verifies: REQ-SYSCALL-93
fn the_kernel_s_announcement_is_read_and_a_process_s_refused() -> Result<(), Failed> {
    ran("announcements_judged_by_sender", Start::bare())?.passed()
}

#[expect(
    clippy::disallowed_methods,
    reason = "its tests send the datagrams, netlink requests and frames the module's calls are judged by (ci/raw-datagram-senders.tsv)"
)]
fn announcements_judged_by_sender() -> Result<(), String> {
    use atomos_syscall::net::netlink::uevent::{self, Heard, Matcher, Refusal};
    use atomos_syscall::net::netlink::{self, KOBJECT_UEVENT, SocketAddrNetlink};
    in_a_network_of_its_own()?;
    let listener = uevent::listen(Waiting::Returns, &Matcher::Subsystem(&[b"net", b"block"]))
        .map_err(|error| format!("a socket in the kernel's group: {}", said(&error)))?;
    // The kernel announces each card it makes, before it answers the
    // request that made them.
    wire::made("uevent0", "uevent1")?;
    let mut buffer = vec![0_u8; uevent::LONGEST];
    let (mut cards, mut lost, mut other) = (0, false, None);
    uevent::for_each_queued(uevent::received, &listener, &mut buffer, |heard| {
        match heard {
            Heard::Announced(announcement) => {
                cards += usize::from(announcement.subsystem() == b"net");
            }
            // A wire's end has a queue each way for every processor, each
            // announced after its card: on a machine of many, more than
            // the socket's receive queue holds. The kernel says the
            // overrun once (`ENOBUFS`), then the announcements it kept,
            // the first card's the first of them.
            Heard::Lost if !lost => lost = true,
            heard => {
                other.get_or_insert_with(|| format!("{heard:?}"));
            }
        }
    })
    .map_err(|error| format!("received: {}", said(&error)))?;
    if let Some(other) = other {
        return Err(format!("the kernel's datagram heard as {other}"));
    }
    check(cards >= 2 || (lost && cards >= 1), || {
        format!("{cards} cards announced, of two, the receive queue overrun: {lost}")
    })?;
    let sender = netlink::socket(KOBJECT_UEVENT, Waiting::Returns)
        .map_err(|error| format!("a uevent socket: {}", said(&error)))?;
    let forged =
        b"add@/devices/forged\0ACTION=add\0DEVPATH=/devices/forged\0SUBSYSTEM=block\0SEQNUM=7\0";
    sendto(
        &sender,
        forged,
        // The kernel's group, 1, which its announcements go to.
        &SocketAddrNetlink::new(0, 1),
    )
    .map_err(|error| format!("sent to the kernel's group: {}", said(&error)))?;
    let port = getsockname(&sender)
        .ok()
        .and_then(|address| SocketAddrNetlink::try_from(address).ok())
        .map(|address| address.port())
        .ok_or("the sender's port")?;
    let mut heard = Vec::new();
    uevent::for_each_queued(uevent::received, &listener, &mut buffer, |one| {
        heard.push(format!("{one:?}"));
    })
    .map_err(|error| format!("received: {}", said(&error)))?;
    let refused = format!("{:?}", Heard::Refused(Refusal::Sender { port }));
    check(heard == [refused], || {
        format!("the process's datagram from port {port} heard as {heard:?}")
    })
}

/// This child in user, mount and network namespaces of its own.
fn in_a_network_of_its_own() -> Result<(), String> {
    in_namespaces()?;
    unshare(UnshareFlags::NEWNET).map_err(|error| format!("a network of its own: {}", said(&error)))
}

/// Technique: partition (a raw IP socket, a packet socket, without any
/// capability); oracle: raw(7) and packet(7) -- each is made only with
/// `CAP_NET_RAW`, `EPERM` otherwise.
fn a_raw_socket_is_refused_without_its_capability() -> Result<(), Failed> {
    ran("raw_socket_refused", Start::bare())?.passed()
}

fn raw_socket_refused() -> Result<(), String> {
    without_capabilities()?;
    let raw = socket(AddressFamily::INET, SocketType::RAW, Some(ipproto::RAW)).map(drop);
    check(raw == Err(Errno::PERM), || format!("raw IP: {raw:?}"))?;
    let packet = socket(AddressFamily::PACKET, SocketType::DGRAM, Some(eth::IP)).map(drop);
    check(packet == Err(Errno::PERM), || format!("packet: {packet:?}"))
}

/// Technique: state transition (a network namespace of its own, nothing
/// sent); oracle: packet(7) -- a packet socket of `ETH_P_ALL` is made with
/// `CAP_NET_RAW` in the network namespace's user namespace -- and
/// recv(2)'s `MSG_DONTWAIT`: `EAGAIN` where nothing came.
fn a_packet_socket_in_a_network_of_its_own_hears_its_loopback() -> Result<(), Failed> {
    ran("loopback_heard", Start::bare())?.passed()
}

fn loopback_heard() -> Result<(), String> {
    in_a_network_of_its_own()?;
    let socket = socket(AddressFamily::PACKET, SocketType::RAW, Some(eth::ALL))
        .map_err(|error| format!("a packet socket: {}", said(&error)))?;
    let mut frame = [0_u8; 64];
    let heard = recvfrom(&socket, &mut frame, RecvFlags::DONTWAIT).map(|(_, from)| from);
    check(heard == Err(Errno::AGAIN), || format!("heard {heard:?}"))
}

/// Technique: partition (a card's index there, one not) and state (the
/// loopback down); oracle: packet(7) -- `bind` to an index no card has is
/// `ENODEV` -- and a frame sent on a card that is down, `ENETDOWN`.
fn a_packet_socket_is_bound_to_a_card_by_its_link_address_and_sends_on_it() -> Result<(), Failed> {
    ran("card_bound", Start::bare())?.passed()
}

#[expect(
    clippy::disallowed_methods,
    reason = "its tests send the datagrams, netlink requests and frames the module's calls are judged by (ci/raw-datagram-senders.tsv)"
)]
fn card_bound() -> Result<(), String> {
    let frame = [0_u8; 60];
    in_a_network_of_its_own()?;
    let socket = socket(AddressFamily::PACKET, SocketType::RAW, Some(eth::PPP_DISC))
        .map_err(|error| format!("a packet socket: {}", said(&error)))?;
    // The loopback, the first card, is down in a new network: bound to
    // it, a frame sent finds it so.
    let card = SocketAddrLink::new(eth::PPP_DISC, 1, [0; 6]);
    let none = SocketAddrLink::new(eth::PPP_SES, 999, [0; 6]);
    let unbound = bind(&socket, &none);
    check(unbound == Err(Errno::NODEV), || {
        format!("bound to no card: {unbound:?}")
    })?;
    bind(&socket, &card).map_err(|error| format!("bound to the loopback: {}", said(&error)))?;
    let sent = sendto(&socket, &frame, &card);
    check(sent == Err(Errno::NETDOWN), || format!("sent: {sent:?}"))
}

/// Technique: state transition (a network namespace of its own); oracle:
/// `network_namespaces(7)` -- a new one has a loopback of its own, down, and
/// no other card -- read by `if_nameindex(3)` and netdevice(7)'s
/// `SIOCGIFFLAGS`.
fn a_namespace_of_its_own_lists_its_own_loopback_alone_and_down() -> Result<(), Failed> {
    // A child in user and network namespaces of its own: its loopback is
    // the namespace's, made down, and no card of the machine's is there.
    ran("own_loopback_listed", Start::bare())?.passed()
}

fn own_loopback_listed() -> Result<(), String> {
    in_a_network_of_its_own()?;
    let socket = socket(AddressFamily::INET, SocketType::DGRAM, None)
        .map_err(|error| format!("a socket: {}", said(&error)))?;
    let listed = interfaces().map_err(|error| format!("listed: {}", said(&error)))?;
    let [loopback] = listed.as_slice() else {
        return Err(format!("listed {listed:?}"));
    };
    check(loopback.index == 1, || format!("listed {listed:?}"))?;
    let name = InterfaceName::read(loopback.name.as_encoded_bytes())
        .map_err(|error| format!("its name: {}", said(&error)))?;
    let flags = interface_flags(&socket, &name);
    check(flags == Ok(InterfaceFlags::LOOPBACK), || {
        format!("its flags: {flags:?}")
    })
}

/// Technique: boundary (a limit of nought descriptors); oracle:
/// getrlimit(2)'s `RLIMIT_NOFILE` -- `EMFILE` for any descriptor beyond it
/// -- and `if_nameindex(3)`, which opens a socket of its own to ask.
fn no_list_is_made_where_no_descriptor_may_be_opened() -> Result<(), Failed> {
    // The C library asks the kernel over a socket of its own, which a
    // process allowed no descriptor cannot open.
    ran("no_list_without_descriptors", Start::bare())?.passed()
}

fn no_list_without_descriptors() -> Result<(), String> {
    let limit =
        getrlimit(Resource::Nofile).map_err(|error| format!("its limit: {}", said(&error)))?;
    let none = Rlimit {
        current: Some(0),
        ..limit
    };
    setrlimit(Resource::Nofile, none).map_err(|error| format!("lowered: {}", said(&error)))?;
    let listed = interfaces();
    // Raised again, so that the child's end writes what it ran where
    // coverage is measured.
    setrlimit(Resource::Nofile, limit).map_err(|error| format!("raised: {}", said(&error)))?;
    check(listed == Err(Errno::MFILE), || format!("listed {listed:?}"))
}

/// Technique: state transition (the peer's credentials kept at the
/// connect, read across user and PID namespaces); oracle: unix(7)'s
/// `SO_PEERCRED` -- the credentials translated into the reader's
/// namespaces, the ID of a process it cannot see nought -- and
/// `user_namespaces(7)`: the user mapped to root is root there.
fn a_peer_outside_the_reader_s_pid_namespace_is_still_its_user() -> Result<(), Failed> {
    // A child in user and PID namespaces of its own starts the reader, the
    // first process of the PID namespace, which reads a socket whose peer,
    // the child, is in a PID namespace it cannot see.
    ran("peer_in_namespaces", Start::bare())?.passed()
}

fn peer_in_namespaces() -> Result<(), String> {
    let (ours, _theirs) =
        UnixStream::pair().map_err(|error| format!("a pair: {}", said(&error)))?;
    in_namespaces()?;
    unshare(UnshareFlags::NEWPID).map_err(|error| format!("a PID namespace: {}", said(&error)))?;
    let start = Start::bare().with(ours.as_fd(), 3).set(PEER, "3");
    ran("peer_unseen", start)
        .map_err(|failed| crate::why(&failed))?
        .passed()
        .map_err(|failed| crate::why(&failed))
}

fn peer_unseen() -> Result<(), String> {
    let mut inherited =
        take_inherited(&[PEER]).map_err(|error| format!("taken: {}", said(&error)))?;
    let ours = inherited.named(PEER).ok_or("no socket handed")?;
    let peer = socket_peercred(&ours).map_err(|error| format!("its peer: {}", said(&error)))?;
    check(
        peer.pid.is_none() && peer.uid.is_root() && peer.gid.as_raw() == 0,
        || format!("{peer:?}"),
    )
}

/// Technique: state transition -- the reader moved into a user namespace
/// that maps no user. Oracle: the kernel's source -- `cred_to_ucred`
/// (`net/core/sock.c`) for `SO_PEERCRED`, and `scm_recv`
/// (`include/net/scm.h`) for `SCM_CREDENTIALS`, map the peer's ids by
/// `from_kuid_munged` and `from_kgid_munged` (`kernel/user_namespace.c`),
/// which answer `overflowuid` and `overflowgid` (`proc_sys_kernel(5)`) for
/// an id the reader's namespace does not map (archreview-r28 Q2-4).
fn an_unmapped_peer_is_the_overflow_user_to_both_readers() -> Result<(), Failed> {
    ran("unmapped_peer", Start::bare())?.passed()
}

/// The overflow user's or group's number (`kind` `uid` or `gid`), as the
/// kernel's `/proc/sys/kernel/overflowuid` or `overflowgid` says it.
fn overflow_id(kind: &str) -> Result<u32, String> {
    let path = format!("/proc/sys/kernel/overflow{kind}");
    let text =
        std::fs::read_to_string(&path).map_err(|error| format!("{path}: {}", said(&error)))?;
    text.trim_end()
        .parse()
        .map_err(|_| format!("{path} holds {text:?}"))
}

fn unmapped_peer() -> Result<(), String> {
    let overflow = (overflow_id("uid")?, overflow_id("gid")?);
    let (reader, sender) = UnixStream::pair().map_err(|error| said(&error))?;
    atomos_syscall::net::sockopt::set_socket_passcred(&reader, true)
        .map_err(|error| format!("SO_PASSCRED: {}", said(&error)))?;
    // A user namespace that maps nobody: neither the reader's own user nor
    // the sender's -- the same process's -- is named in it.
    unshare(UnshareFlags::NEWUSER)
        .map_err(|error| format!("a user namespace: {}", said(&error)))?;
    atomos_syscall::net::sendmsg(&sender, b"x", &[], atomos_syscall::net::SendFlags::empty())
        .map_err(|error| format!("sent: {}", said(&error)))?;
    let heard = atomos_syscall::net::recvmsg(&reader, &mut [0_u8; 1], RecvFlags::empty())
        .map_err(|error| format!("received: {}", said(&error)))?;
    let sent = heard.credentials.ok_or("no credentials came")?;
    check((sent.uid.as_raw(), sent.gid.as_raw()) == overflow, || {
        format!("SCM_CREDENTIALS said {sent:?}, the overflow ids are {overflow:?}")
    })?;
    check(sent.pid == atomos_syscall::process::getpid().ok(), || {
        format!("SCM_CREDENTIALS said process {:?}", sent.pid)
    })?;
    let peer =
        socket_peercred(&reader).map_err(|error| format!("SO_PEERCRED: {}", said(&error)))?;
    check((peer.uid.as_raw(), peer.gid.as_raw()) == overflow, || {
        format!("SO_PEERCRED said {peer:?}, the overflow ids are {overflow:?}")
    })
}

/// An Ethernet frame from the card `02:00:00:00:00:01` to `to`, of
/// `kind`, carrying `payload`.
fn frame(to: [u8; 6], kind: u16, payload: &[u8]) -> Vec<u8> {
    [&to[..], &[2, 0, 0, 0, 0, 1], &kind.to_be_bytes(), payload].concat()
}

/// Every card's address, `ff:ff:ff:ff:ff:ff`.
const BROADCAST: [u8; 6] = [0xff; 6];

/// An IPv4 datagram (RFC 791) of UDP (RFC 768) from port `from` to port
/// `to`, `fragment` its flags and fragment offset, with `payload`; its
/// header's checksum the sum it must have, the UDP one none (nought).
fn udp(from: u16, to: u16, fragment: u16, payload: &[u8]) -> Vec<u8> {
    let total = u16::try_from(28 + payload.len()).unwrap_or(u16::MAX);
    let mut header = [0_u8; 20];
    header[0] = 0x45;
    header[2..4].copy_from_slice(&total.to_be_bytes());
    header[6..8].copy_from_slice(&fragment.to_be_bytes());
    header[8] = 64;
    header[9] = 17;
    header[16..20].copy_from_slice(&[255; 4]);
    let sum: u32 = header
        .chunks(2)
        .map(|pair| u32::from(u16::from_be_bytes([pair[0], pair[1]])))
        .sum();
    let folded = (sum & 0xffff) + (sum >> 16);
    let checksum = !u16::try_from((folded & 0xffff) + (folded >> 16)).unwrap_or(u16::MAX);
    header[10..12].copy_from_slice(&checksum.to_be_bytes());
    let length = u16::try_from(8 + payload.len()).unwrap_or(u16::MAX);
    [
        &header[..],
        &from.to_be_bytes(),
        &to.to_be_bytes(),
        &length.to_be_bytes(),
        &[0, 0],
        payload,
    ]
    .concat()
}

/// A DHCP message (RFC 2131, RFC 2132) of `op` -- 1 a client's, 2 a
/// server's -- and of the message type `kind`: the fixed part, the
/// magic cookie, the type, the end.
fn dhcp(op: u8, kind: u8) -> Vec<u8> {
    let mut message = vec![0_u8; 236];
    message[..4].copy_from_slice(&[op, 1, 6, 0]);
    message[4..8].copy_from_slice(&0x5eed_0001_u32.to_be_bytes());
    message[28..34].copy_from_slice(&[2, 0, 0, 0, 0, 1]);
    message.extend_from_slice(&[99, 130, 83, 99, 53, 1, kind, 255]);
    message
}

/// An ARP packet (RFC 826) of `operation`, broadcast: its sender
/// `02:00:00:00:00:01` at nought, asking for 192.0.2.7.
fn arp(operation: u8) -> Vec<u8> {
    let packet = [
        &[0, 1, 8, 0, 6, 4, 0, operation][..],
        &[2, 0, 0, 0, 0, 1],
        &[0; 4],
        &[0; 6],
        &[192, 0, 2, 7],
    ]
    .concat();
    frame(BROADCAST, 0x0806, &packet)
}

/// A PPPoE discovery packet (RFC 2516 5) of `code`, broadcast, asking
/// for any service.
fn discovery(code: u8) -> Vec<u8> {
    frame(
        BROADCAST,
        0x8863,
        &[0x11, code, 0, 0, 0, 4, 0x01, 0x01, 0, 0],
    )
}

/// The UDP ports of DHCP (RFC 2131): the server's and the client's.
const SERVER_PORT: u16 = 67;
const CLIENT_PORT: u16 = 68;

/// A filter, or why not.
fn made_filter(program: &[Instruction]) -> Result<Filter, String> {
    Filter::new(program).map_err(|error| format!("a filter: {error:?}"))
}

/// The filter of a DHCP client's packet socket of whole frames, as
/// `n-dhcp4` writes it: an IPv4 datagram of UDP, no fragment of one, to
/// the client's port; nothing else.
fn dhcp_client_filter() -> Result<Filter, String> {
    made_filter(&[
        Instruction::load(Size::Byte, 14 + 9),
        Instruction::jump_if_equal(17, 0, 5),
        Instruction::load(Size::Half, 14 + 6),
        Instruction::jump_if_any_set(0x3fff, 3, 0),
        Instruction::load_header_length(14),
        Instruction::load_indexed(Size::Half, 14 + 2),
        Instruction::jump_if_equal(u32::from(CLIENT_PORT), 1, 0),
        Instruction::reject(),
        Instruction::accept(),
    ])
}

/// What the socket on the card `card` hears next, `what` by name, waited
/// for within an answer's bound: the wire hands a frame on within its
/// send, or very soon. Nothing heard is said with which frame was not
/// heard on which card.
#[expect(
    clippy::disallowed_methods,
    reason = "a test of atomos-syscall's own, over the poll(2) it owns (ci/owners.tsv, decision 0149)"
)]
fn heard(socket: &OwnedFd, card: &str, what: &str) -> Result<Vec<u8>, String> {
    let mut ready = [PollFd::new(socket, PollFlags::IN)];
    let within = Timespec::from(Timeout::Answer.duration());
    let polled = poll(&mut ready, Some(&within));
    check(polled == Ok(1), || {
        format!("nothing heard of {what} on {card}: {polled:?}")
    })?;
    let mut frame = vec![0_u8; 2048];
    let put = recv(socket, &mut frame, RecvFlags::DONTWAIT)
        .map_err(|error| format!("received: {}", said(&error)))?
        .length;
    frame.truncate(put);
    Ok(frame)
}

/// The name `name`, read as every caller reads a card's name.
fn card(name: &str) -> Result<InterfaceName, String> {
    name.parse()
        .map_err(|error| format!("no card's name {name:?}: {}", said(&error)))
}

/// The index of the card `name`, asked over `probe`.
fn index_of(probe: &OwnedFd, name: &str) -> Result<u32, String> {
    name_to_index(probe, &card(name)?).map_err(|error| format!("no card {name}: {}", said(&error)))
}

/// Verifies: REQ-SYSCALL-3. Technique: scenario, partition. Oracle:
/// observation -- what a card's peer and a second wire's ends hear.
fn a_dhcp_discovery_an_arp_probe_and_a_padi_leave_by_one_card_which_alone_is_heard()
-> Result<(), Failed> {
    // The lab check of roadmap M21.7: an engine's three packet sockets
    // on one card, each made by `packet_socket` with its filter locked,
    // in a network of the test's own with two wires, a0 to a1 and b0 to
    // b1. Each first frame leaves by a0 and arrives at a1 whole; what
    // arrives at a0, a socket hears only where its filter keeps it, and
    // what arrives at b0, none of them.
    ran("one_card_heard", Start::bare())?.passed()
}

fn one_card_heard() -> Result<(), String> {
    in_a_network_of_its_own()?;
    wire::made("a0", "a1")?;
    wire::made("b0", "b1")?;
    let probe = socket(AddressFamily::INET, SocketType::DGRAM, None)
        .map_err(|error| format!("a probe: {}", said(&error)))?;
    let on = |protocol, card: &str, filter: &Filter| -> Result<OwnedFd, String> {
        packet_socket(
            SocketType::RAW,
            &SocketAddrLink::new(protocol, index_of(&probe, card)?, [0; 6]),
            filter,
            Waiting::Returns,
        )
        .map_err(|error| format!("a packet socket on {card}: {}", said(&error)))
    };
    let everything = made_filter(&[Instruction::accept()])?;
    let client = on(eth::IP, "a0", &dhcp_client_filter()?)?;
    let arp_socket = on(eth::ARP, "a0", &everything)?;
    let discovery_socket = on(eth::PPP_DISC, "a0", &everything)?;
    // RFC 2131 4.4.1's DHCPDISCOVER, from 0.0.0.0 to every address;
    // RFC 5227 2.1.1's probe, its sender's protocol address nought;
    // RFC 2516 5.1's PADI, asking for any service.
    let discover = frame(
        BROADCAST,
        0x0800,
        &udp(CLIENT_PORT, SERVER_PORT, 0, &dhcp(1, 1)),
    );
    let arp_probe = arp(1);
    let padi = discovery(0x09);
    for (socket, protocol, sent, what) in [
        (&client, eth::IP, &discover, "the DHCPDISCOVER"),
        (&arp_socket, eth::ARP, &arp_probe, "the ARP probe"),
        (&discovery_socket, eth::PPP_DISC, &padi, "the PADI"),
    ] {
        let peer = on(protocol, "a1", &everything)?;
        let put = send(socket, sent);
        check(put == Ok(sent.len()), || format!("sent {put:?}"))?;
        let arrived = heard(&peer, "a1", what)?;
        check(&arrived == sent, || {
            format!("the frame did not leave whole by a0: {arrived:?}")
        })?;
    }
    // Arriving at a0: a server's DHCPOFFER to the client's port is
    // heard; to the server's port, or a fragment, is not -- sent
    // first, on the same wire, so that they would be heard first.
    let offer = frame(
        BROADCAST,
        0x0800,
        &udp(SERVER_PORT, CLIENT_PORT, 0, &dhcp(2, 2)),
    );
    let to_the_server = frame(
        BROADCAST,
        0x0800,
        &udp(CLIENT_PORT, SERVER_PORT, 0, &dhcp(1, 3)),
    );
    let fragment = frame(
        BROADCAST,
        0x0800,
        &udp(SERVER_PORT, CLIENT_PORT, 0x2000, &dhcp(2, 2)),
    );
    // Arriving at b0, another card -- the offer, a probe and a PADI
    // --: heard by b0's sockets, and never by a0's, whose filters
    // would keep each; each of a0's hears first what arrives at a0
    // after.
    for (protocol, sent, what) in [
        (eth::IP, &offer, "the DHCPOFFER"),
        (eth::ARP, &arp_probe, "the ARP probe"),
        (eth::PPP_DISC, &padi, "the PADI"),
    ] {
        let elsewhere = on(protocol, "b1", &everything)?;
        let witness = on(protocol, "b0", &everything)?;
        let put = send(&elsewhere, sent);
        check(put == Ok(sent.len()), || format!("sent {put:?}"))?;
        let arrived = heard(&witness, "b0", what)?;
        check(&arrived == sent, || format!("b0 heard {arrived:?}"))?;
    }
    // RFC 826's reply and RFC 2516 5.2's PADO, arriving at a0.
    let reply = arp(2);
    let pppoe_offer = discovery(0x07);
    for (socket, protocol, sent, what) in [
        (&arp_socket, eth::ARP, &reply, "the ARP reply"),
        (&discovery_socket, eth::PPP_DISC, &pppoe_offer, "the PADO"),
    ] {
        let peer = on(protocol, "a1", &everything)?;
        let put = send(&peer, sent);
        check(put == Ok(sent.len()), || format!("sent {put:?}"))?;
        let arrived = heard(socket, "a0", what)?;
        check(&arrived == sent, || {
            format!("a0's socket heard another frame first: {arrived:?}")
        })?;
    }
    let server = on(eth::IP, "a1", &everything)?;
    for sent in [&to_the_server, &fragment, &offer] {
        let put = send(&server, sent);
        check(put == Ok(sent.len()), || format!("sent {put:?}"))?;
    }
    let arrived = heard(&client, "a0", "the DHCPOFFER")?;
    check(arrived == offer, || {
        format!("the client heard another frame before the offer: {arrived:?}")
    })?;
    let mut nothing = [0_u8; 64];
    let more = recv(&client, &mut nothing, RecvFlags::DONTWAIT);
    check(more == Err(Errno::AGAIN), || {
        format!("the client heard more: {more:?}")
    })
}

/// Verifies: REQ-SYSCALL-3. Technique: partition. Oracle: observation --
/// packet(7)'s refusals, step by step: `EPERM` without `CAP_NET_RAW`,
/// `ENODEV` for no card, `ESOCKTNOSUPPORT` for a kind no packet socket is.
fn a_packet_socket_for_a_link_is_refused_as_the_kernel_refuses_its_steps() -> Result<(), Failed> {
    ran("packet_socket_unprivileged", Start::bare())?.passed()?;
    ran("packet_socket_steps", Start::bare())?.passed()
}

/// The link of every protocol on the card `index`.
fn link(index: u32) -> SocketAddrLink {
    SocketAddrLink::new(eth::ALL, index, [0; 6])
}

fn packet_socket_unprivileged() -> Result<(), String> {
    // Without CAP_NET_RAW, none is made.
    without_capabilities()?;
    let everything = made_filter(&[Instruction::accept()])?;
    let made = packet_socket(SocketType::RAW, &link(1), &everything, Waiting::Blocks).map(drop);
    check(made == Err(Errno::PERM), || format!("made: {made:?}"))
}

fn packet_socket_steps() -> Result<(), String> {
    in_a_network_of_its_own()?;
    let everything = made_filter(&[Instruction::accept()])?;
    // A card no index names; a kind no packet socket is.
    let absent = packet_socket(SocketType::RAW, &link(999), &everything, Waiting::Blocks).map(drop);
    check(absent == Err(Errno::NODEV), || {
        format!("no card: {absent:?}")
    })?;
    let stream =
        packet_socket(SocketType::STREAM, &link(1), &everything, Waiting::Blocks).map(drop);
    check(
        stream.map_err(Errno::raw_os_error) == Err(libc::ESOCKTNOSUPPORT),
        || format!("a stream: {stream:?}"),
    )?;
    // Made: bound to the card and its protocol, its filter locked,
    // closed on exec, waiting as asked.
    let socket = packet_socket(SocketType::DGRAM, &link(1), &everything, Waiting::Returns)
        .map_err(|error| format!("made: {}", said(&error)))?;
    let bound = getsockname(&socket).map_err(|error| format!("its address: {}", said(&error)))?;
    check(bound.family() == Some(AddressFamily::PACKET), || {
        format!("bound as {bound:?}")
    })?;
    let flags = fcntl_getfl(&socket).map_err(|error| format!("its flags: {}", said(&error)))?;
    check(flags.contains(OFlags::NONBLOCK), || format!("{flags:?}"))?;
    let closed = fcntl_getfd(&socket);
    check(
        closed.is_ok_and(|flags| flags.contains(FdFlags::CLOEXEC)),
        || format!("{closed:?}"),
    )?;
    let locked = attach_and_lock(&socket, &everything);
    check(locked == Err(Errno::PERM), || {
        format!("not locked: {locked:?}")
    })?;
    // A socket bound to no card sends nowhere.
    let unbound = atomos_syscall::net::socket(AddressFamily::PACKET, SocketType::RAW, None)
        .map_err(|error| format!("made: {}", said(&error)))?;
    let sent = send(&unbound, &[0; 60]);
    check(sent == Err(Errno::NXIO), || format!("sent: {sent:?}"))
}

/// Verifies: REQ-SYSCALL-1, REQ-NET-871. Technique: partition -- bound to
/// a card, and to none -- with the card's name at its longest (boundary).
/// Oracle: observation -- a datagram broadcast by a socket bound to a card leaves
/// by that card where no route would take it (socket(7),
/// `SO_BINDTODEVICE`), and one of a socket bound to none finds no route.
fn a_socket_is_bound_to_a_card_by_its_whole_longest_name_and_unbound_again() -> Result<(), Failed> {
    // A card named with the fifteen bytes a name has at most, in a network
    // of the test's own, bound by that whole name, laid into the call as
    // the one reader of a card's name took it.
    ran("whole_name_bound", Start::bare())?.passed()
}

#[expect(
    clippy::disallowed_methods,
    reason = "its tests send the datagrams, netlink requests and frames the module's calls are judged by (ci/raw-datagram-senders.tsv)"
)]
fn whole_name_bound() -> Result<(), String> {
    in_a_network_of_its_own()?;
    let longest = "abcdefghijklmno";
    wire::made(longest, "peer")?;
    let probe = socket(AddressFamily::INET, SocketType::DGRAM, None)
        .map_err(|error| format!("a probe: {}", said(&error)))?;
    let everything = made_filter(&[Instruction::accept()])?;
    let witness = packet_socket(
        SocketType::RAW,
        &SocketAddrLink::new(eth::IP, index_of(&probe, "peer")?, [0; 6]),
        &everything,
        Waiting::Returns,
    )
    .map_err(|error| format!("a packet socket on the peer: {}", said(&error)))?;
    let everyone = SocketAddrV4::new(Ipv4Addr::BROADCAST, 9);
    let sender = || -> Result<OwnedFd, String> {
        let sender = socket(AddressFamily::INET, SocketType::DGRAM, None)
            .map_err(|error| format!("a socket: {}", said(&error)))?;
        set_socket_broadcast(&sender, true)
            .map_err(|error| format!("broadcast: {}", said(&error)))?;
        Ok(sender)
    };
    // Unbound, a broadcast finds no route in a network with no address.
    let unbound = sender()?;
    let lost = sendto(&unbound, b"x", &everyone);
    check(lost == Err(Errno::NETUNREACH), || {
        format!("unbound: {lost:?}")
    })?;
    // The whole name: bound, and the broadcast leaves by that card.
    let bound = sender()?;
    set_socket_bindtodevice(&bound, Some(&card(longest)?))
        .map_err(|error| format!("bound by its whole name: {}", said(&error)))?;
    sendto(&bound, b"bound", &everyone)
        .map_err(|error| format!("sent by the card: {}", said(&error)))?;
    let arrived = heard(&witness, "peer", "the broadcast")?;
    check(arrived.ends_with(b"bound"), || {
        format!("the peer heard {arrived:?}")
    })?;
    // Unbound again: no route again.
    set_socket_bindtodevice(&bound, None).map_err(|error| format!("unbound: {}", said(&error)))?;
    let lost = sendto(&bound, b"x", &everyone);
    check(lost == Err(Errno::NETUNREACH), || {
        format!("unbound: {lost:?}")
    })
}

/// Verifies: REQ-SYSCALL-1. Technique: state transition. Oracle:
/// socket(7) -- without `CAP_NET_RAW` a socket is bound to a card once and
/// never again, not to another card, not to none.
fn a_second_binding_needs_cap_net_raw() -> Result<(), Failed> {
    ran("bound_once", Start::bare())?.passed()
}

fn bound_once() -> Result<(), String> {
    let socket = socket(AddressFamily::INET, SocketType::DGRAM, None)
        .map_err(|error| format!("a socket: {}", said(&error)))?;
    without_capabilities()?;
    let first = set_socket_bindtodevice(&socket, Some(&InterfaceName::LOOPBACK));
    check(first == Ok(()), || format!("first: {first:?}"))?;
    let again = set_socket_bindtodevice(&socket, Some(&InterfaceName::LOOPBACK));
    check(again == Err(Errno::PERM), || format!("again: {again:?}"))?;
    let none = set_socket_bindtodevice(&socket, None);
    check(none == Err(Errno::PERM), || format!("to none: {none:?}"))
}

/// Verifies: REQ-SYSCALL-3. Technique: partition. Oracle: specification.
/// The premise of the rule `wire::made` waits by
/// (`atomos_netlink::route::KernelLink::transmits`), held to the kernel
/// (operstates.rst): a card up whose operational state nothing ever
/// wrote -- the loopback's, whose carrier never changes -- is unknown,
/// and the kernel calls it running all the same; a card that is not
/// there has no state.
fn a_card_in_an_operational_state_unknown_is_called_running() -> Result<(), Failed> {
    ran("unknown_state_running", Start::bare())?.passed()
}

fn unknown_state_running() -> Result<(), String> {
    in_a_network_of_its_own()?;
    let probe = socket(AddressFamily::INET, SocketType::DGRAM, None)
        .map_err(|error| format!("a probe: {}", said(&error)))?;
    let loopback = i32::try_from(index_of(&probe, "lo")?)
        .map_err(|error| format!("the loopback's index: {}", said(&error)))?;
    let up = libc::IFF_UP.cast_unsigned();
    wire::new_link(0, &wire::link_message(loopback, up, up))?;
    let flags = interface_flags(&probe, &InterfaceName::LOOPBACK)
        .map_err(|error| format!("the loopback's flags: {}", said(&error)))?;
    check(flags.contains(InterfaceFlags::RUNNING), || {
        format!("the loopback not called running: {flags:?}")
    })?;
    let state = wire::operational_state(loopback)?;
    check(state == u8::try_from(libc::IF_OPER_UNKNOWN).ok(), || {
        format!("the loopback's state {state:?}, not unknown")
    })?;
    let none = wire::operational_state(999)?;
    check(none.is_none(), || {
        format!("a card not there in the state {none:?}")
    })
}

/// Technique: boundary (port 1023, the last reserved one, without any
/// capability). Oracle: vsock(7) -- a port below 1024 is bound only with
/// `CAP_NET_BIND_SERVICE`, `EACCES` otherwise; 1024 and above are
/// anyone's, and another program's on this machine may hold one.
fn a_vsock_port_below_1024_is_refused_without_the_capability() -> Result<(), Failed> {
    ran("vsock_reserved_refused", Start::bare())?.passed()
}

fn vsock_reserved_refused() -> Result<(), String> {
    without_capabilities()?;
    let reserved = socket(AddressFamily::VSOCK, SocketType::STREAM, None)
        .map_err(|error| format!("a socket: {}", said(&error)))?;
    let bound = bind(&reserved, &SocketAddrVsock::new(libc::VMADDR_CID_ANY, 1023));
    check(bound == Err(Errno::ACCESS), || {
        format!("port 1023: {bound:?}")
    })
}
