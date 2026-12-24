// SPDX-License-Identifier: Apache-2.0

//! `atomos_syscall::net` -- its sockets, `netdevice` and `sockopt` -- in a
//! process of its own: sockets refused without a capability, a network
//! namespace of the child's with its own loopback, a list of cards refused
//! where no descriptor may be opened, and a peer outside the reader's PID
//! namespace.

use std::os::fd::AsFd as _;
use std::os::unix::net::UnixStream;

use atomos_error::said;
use atomos_syscall::io::take_inherited;
use atomos_syscall::net::netdevice::{InterfaceFlags, interface_flags, interfaces};
use atomos_syscall::net::sockopt::socket_peercred;
use atomos_syscall::net::{
    AddressFamily, RecvFlags, SocketAddrLink, SocketType, bind, eth, ipproto, recvfrom, sendto,
    socket,
};
use atomos_syscall::process::{Resource, Rlimit, getrlimit, setrlimit};
use atomos_syscall::thread::{UnshareFlags, unshare};
use atomos_syscall_process::Errno;
use libtest_mimic::Failed;

use crate::thread::{in_namespaces, without_capabilities};
use crate::{Part, Start, Test, check, ran};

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
];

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
    let heard = recvfrom(&socket, &mut frame, RecvFlags::DONTWAIT).map(|(_, _, from)| from);
    check(heard == Err(Errno::AGAIN), || format!("heard {heard:?}"))
}

/// Technique: partition (a card's index there, one not) and state (the
/// loopback down); oracle: packet(7) -- `bind` to an index no card has is
/// `ENODEV` -- and a frame sent on a card that is down, `ENETDOWN`.
fn a_packet_socket_is_bound_to_a_card_by_its_link_address_and_sends_on_it() -> Result<(), Failed> {
    ran("card_bound", Start::bare())?.passed()
}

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
    let flags = interface_flags(&socket, &loopback.name);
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
