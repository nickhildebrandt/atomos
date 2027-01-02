// SPDX-License-Identifier: Apache-2.0

//! The kernel's own answers, framed and read by `atomos-netlink`: a request
//! sent on a netlink socket of the test's network namespace, and what the
//! kernel says to it -- a dump of its links, a refusal with its errno and,
//! where the socket asked, its words and the attribute it refused; the
//! generic controller's families, ethtool's answers about the loopback and
//! its refusals, and `nf_tables`' refusal of a process without privilege;
//! and the sockets' diagnostics of the namespace, this process's own
//! sockets among them. The test's process has no capability: every
//! request here is one any process may make.
//!
//! Nothing is waited for: the kernel queues the first part of an answer
//! within the `sendto` that asks for it (`netlink_unicast` runs the
//! handler in the sender's context) and each further part of a dump within
//! the receive before it (`netlink_recvmsg` calls `netlink_dump`), so the
//! socket never blocks, and an answer the reader never ends fails at once
//! as nothing come -- no timeout to set (CONTRIBUTING §5d rules 35, 38).

use std::net::{TcpListener, UdpSocket};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::linux::net::SocketAddrExt as _;
use std::os::unix::fs::MetadataExt as _;
use std::os::unix::net::UnixListener;

use atomos_netlink::diagnostics::{self, Asked, Diagnostics, KernelSocket, Transport, UnixName};
use atomos_netlink::ethtool::{self, Device, Ethtool};
use atomos_netlink::generic::controller::{self, Controller, Families};
use atomos_netlink::generic::{Command, Family, Generic};
use atomos_netlink::nftables::{NfTables, Tables};
use atomos_netlink::{
    Error, Explanation, Heard, NetlinkDeserializable, NetlinkSerializable, Requests,
};
use atomos_syscall::net::netlink::{SocketAddrNetlink, Switch};
use atomos_syscall::net::{Protocol, RecvFlags, Waiting};
use atomos_syscall_process::Errno;
use netlink_packet_core::{NLM_F_ACK, NLM_F_DUMP};
use netlink_packet_route::RouteNetlinkMessage;
use netlink_packet_route::link::LinkMessage;

/// A netlink socket of `protocol`, bound, whose calls never wait.
fn socket(protocol: Protocol) -> OwnedFd {
    let socket =
        atomos_syscall::net::netlink::socket(protocol, Waiting::Returns).expect("a netlink socket");
    atomos_syscall::net::bind(&socket, &SocketAddrNetlink::new(0, 0)).expect("bound");
    socket
}

/// A route netlink socket, bound, whose calls never wait.
fn route() -> OwnedFd {
    socket(atomos_syscall::net::netlink::ROUTE)
}

/// A socket of `protocol` that asks the kernel to say why it refuses
/// (`NETLINK_EXT_ACK`) and to check a dump's request whole
/// (`NETLINK_GET_STRICT_CHK`).
fn explaining(protocol: Protocol) -> OwnedFd {
    let socket = socket(protocol);
    for switch in [Switch::ExtendedAcknowledgement, Switch::StrictCheck] {
        atomos_syscall::net::netlink::set_switch(&socket, switch, true).expect("switched");
    }
    socket
}

/// Sends `message` with `flags` (`NLM_F_REQUEST` is the framer's) and reads
/// its answer to its end, handing each message of it to `each`.
#[expect(
    clippy::disallowed_methods,
    reason = "its test asks the kernel over netlink, the crate's own family (ci/raw-datagram-senders.tsv)"
)]
fn asked<Q: NetlinkSerializable, T: NetlinkDeserializable>(
    socket: &OwnedFd,
    requests: &mut Requests,
    message: Q,
    flags: u16,
    mut each: impl FnMut(T),
) -> Result<Heard, Error> {
    let request = requests.framed(message, flags);
    atomos_syscall::net::sendto(socket, request.bytes(), &SocketAddrNetlink::new(0, 0))
        .expect("sent");
    let mut answer = request.answer();
    let mut buffer = vec![0; 64 * 1024];
    loop {
        let size = atomos_syscall::net::recv(socket, &mut buffer, RecvFlags::empty())
            .expect("the kernel's answer, queued before this receive")
            .length;
        match answer.read(&buffer[..size], &mut each)? {
            Heard::Continues => {}
            heard => return Ok(heard),
        }
    }
}

/// Verifies: REQ-NETLINK-1, REQ-NETLINK-3, REQ-NETLINK-6. Technique: scenario. Oracle: observation.
/// The kernel reads the request as framed and dumps its links to the end:
/// the loopback is among them, named `lo`, as every network namespace has
/// it, and the reader ends the answer where the kernel ended it.
#[test]
fn the_kernel_dumps_its_links_to_a_request_framed_here_and_the_loopback_is_among_them() {
    let socket = route();
    let mut requests = Requests::default();
    let mut links = Vec::new();
    let heard = asked(
        &socket,
        &mut requests,
        RouteNetlinkMessage::GetLink(LinkMessage::default()),
        NLM_F_DUMP,
        |message| {
            if let RouteNetlinkMessage::NewLink(link) = message {
                links.extend(atomos_netlink::route::link(&link));
            }
        },
    )
    .expect("the links");
    assert_eq!(heard, Heard::Dumped);
    let lo = links
        .iter()
        .find(|link| link.name == "lo")
        .expect("the loopback");
    // The loopback is the first link of every namespace.
    assert_eq!(lo.index, 1);
    // The request after it is numbered on, and the kernel answers it too.
    let heard = asked(
        &socket,
        &mut requests,
        RouteNetlinkMessage::GetLink(LinkMessage::default()),
        NLM_F_DUMP,
        |_: RouteNetlinkMessage| {},
    )
    .expect("the links again");
    assert_eq!(heard, Heard::Dumped);
}

/// Verifies: REQ-NETLINK-3. Technique: partition. Oracle: observation.
/// A link the namespace does not have is refused by the kernel, and the
/// reader says the refusal with the kernel's errno, `ENODEV`.
#[test]
fn the_kernel_s_refusal_is_read_with_its_errno() {
    let socket = route();
    let mut requests = Requests::default();
    let mut absent = LinkMessage::default();
    absent.header.index = u32::MAX >> 1;
    let refused = asked(
        &socket,
        &mut requests,
        RouteNetlinkMessage::GetLink(absent),
        0,
        |_: RouteNetlinkMessage| {},
    )
    .expect_err("no such link");
    assert_eq!(refused.errno(), Some(Errno::NODEV.raw_os_error()));
}

/// The extended acknowledgement of a refusal.
fn explanation(refused: &Error) -> &Explanation {
    let Error::Refused { explanation, .. } = refused else {
        panic!("a refusal: {refused:?}");
    };
    explanation
}

/// Verifies: REQ-NETLINK-27, REQ-SYSCALL-104. Technique: partition. Oracle: specification.
/// A dump of links filtered by a link's index, which link dumps do not
/// filter by: a socket that asked for strict checks is refused with
/// `EINVAL`, and the kernel's words and the offending header field said
/// (`rtnl_valid_dump_ifinfo_req`); one that did not is answered whole,
/// the filter passed over.
#[test]
fn a_strict_dump_s_filter_the_kernel_does_not_know_is_refused_and_said() {
    let mut filtered = LinkMessage::default();
    filtered.header.index = 1;
    let refused = asked(
        &explaining(atomos_syscall::net::netlink::ROUTE),
        &mut Requests::default(),
        RouteNetlinkMessage::GetLink(filtered.clone()),
        NLM_F_DUMP,
        |_: RouteNetlinkMessage| {},
    )
    .expect_err("refused");
    assert_eq!(refused.errno(), Some(Errno::INVAL.raw_os_error()));
    assert_eq!(
        explanation(&refused).message.as_deref(),
        Some("Filter by device index not supported for link dumps")
    );
    let heard = asked(
        &route(),
        &mut Requests::default(),
        RouteNetlinkMessage::GetLink(filtered),
        NLM_F_DUMP,
        |_: RouteNetlinkMessage| {},
    );
    assert_eq!(heard.expect("answered"), Heard::Dumped);
}

/// The family named `name`, as the controller answers for it.
fn family(socket: &OwnedFd, name: &str) -> Result<Controller, Error> {
    let mut found = Vec::new();
    asked(
        socket,
        &mut Requests::default(),
        controller::family(name).expect("written"),
        NLM_F_ACK,
        |answer: Generic<Controller>| found.push(answer.message),
    )?;
    Ok(found.pop().expect("the family"))
}

/// Verifies: REQ-NETLINK-22, REQ-NETLINK-21. Technique: partition. Oracle: specification.
/// The controller says ethtool's number, version and its group `monitor`
/// (`ETHTOOL_GENL_NAME`, `_VERSION`, `_MCGRP_MONITOR_NAME`), and itself by
/// its fixed number; a family the kernel has not is refused with
/// `ENOENT`.
#[test]
fn the_controller_says_each_family_by_its_name_and_refuses_one_not_there() {
    let generic = explaining(atomos_syscall::net::netlink::GENERIC);
    let mut families = Families::new();
    let ethtool = family(&generic, Ethtool::NAME).expect("ethtool");
    families.heard(&ethtool);
    let known = families.resolved("ethtool").expect("known");
    assert!(known.number >= controller::NUMBER, "{}", known.number);
    assert_eq!(known.version, 1);
    assert!(families.group("ethtool", ethtool::MONITOR).is_some());
    let Controller::Family(itself) = family(&generic, Controller::NAME).expect("nlctrl") else {
        panic!("a family");
    };
    assert_eq!(itself.number, controller::NUMBER);
    assert_eq!(itself.groups.get("notify"), Some(&controller::NOTIFY));
    let refused = family(&generic, "atomos-none").expect_err("no such family");
    assert_eq!(refused.errno(), Some(Errno::NOENT.raw_os_error()));
}

/// `command` of ethtool, asked of the family's number on `socket`; its
/// answer's messages.
fn ethtool(socket: &OwnedFd, command: Command) -> Result<Vec<Ethtool>, Error> {
    let Controller::Family(family) = family(socket, Ethtool::NAME)? else {
        panic!("a family");
    };
    let mut answered = Vec::new();
    asked(
        socket,
        &mut Requests::default(),
        command.to(family.number),
        // An answer ends at its acknowledgement: a request's reply is no
        // dump, and has no end of its own.
        NLM_F_ACK,
        |answer: Generic<Ethtool>| answered.push(answer.message),
    )?;
    Ok(answered)
}

/// Verifies: REQ-NETLINK-23. Technique: partition. Oracle: specification.
/// The loopback's features as the kernel's `loopback.c` and
/// `NETIF_F_NEVER_CHANGE` fix them: `loopback` on and not the driver's to
/// change and not fixed, `vlan-challenged` fixed, as for every card; its
/// link up (`always_on`); asked by name and by index alike.
#[test]
fn the_loopback_s_features_and_link_are_read_by_name_and_by_index() {
    let generic = explaining(atomos_syscall::net::netlink::GENERIC);
    for device in [Device::Name("lo"), Device::Index(1)] {
        let answered =
            ethtool(&generic, ethtool::features_of(device).expect("written")).expect("features");
        let [Ethtool::Features(features)] = answered.as_slice() else {
            panic!("one answer: {answered:?}");
        };
        assert_eq!(
            (features.card.index, features.card.name.as_str()),
            (1, "lo")
        );
        assert_eq!(features.active.named("loopback"), Some(true));
        assert_eq!(features.changeable.named("loopback"), Some(false));
        assert_eq!(features.fixed.named("loopback"), Some(false));
        assert_eq!(features.fixed.named("vlan-challenged"), Some(true));
    }
    let answered = ethtool(
        &generic,
        ethtool::link_state_of(Device::Name("lo")).expect("written"),
    )
    .expect("the link state");
    let [Ethtool::LinkState(state)] = answered.as_slice() else {
        panic!("one answer: {answered:?}");
    };
    assert_eq!(state.link, Some(true));
}

/// Verifies: REQ-NETLINK-23, REQ-NETLINK-27. Technique: partition. Oracle: specification.
/// The kernel's refusals: a driver without an operation -- the loopback
/// has no rings, no channels and no link modes -- answers `EOPNOTSUPP`; a
/// card not there
/// `ENODEV`, its words and the offset of the attribute that named it said
/// (`ethnl_parse_header_dev_get`): after the netlink header, the generic
/// one and the header's nest, 24 bytes in.
#[test]
fn ethtool_s_refusals_say_why_and_where() {
    let generic = explaining(atomos_syscall::net::netlink::GENERIC);
    for command in [
        ethtool::rings_of(Device::Name("lo")),
        ethtool::channels_of(Device::Name("lo")),
        ethtool::link_modes_of(Device::Name("lo")),
    ] {
        let refused = ethtool(&generic, command.expect("written")).expect_err("not supported");
        assert_eq!(refused.errno(), Some(Errno::OPNOTSUPP.raw_os_error()));
    }
    let refused = ethtool(
        &generic,
        ethtool::features_of(Device::Name("atomos-none0")).expect("written"),
    )
    .expect_err("no such card");
    assert_eq!(refused.errno(), Some(Errno::NODEV.raw_os_error()));
    assert_eq!(
        explanation(&refused),
        &Explanation {
            message: Some("no device matches name".to_owned()),
            offset: Some(24),
            missing: None,
        }
    );
}

/// Verifies: REQ-NETLINK-25. Technique: partition. Oracle: specification.
/// `nfnetlink` answers no process without `CAP_NET_ADMIN` over the network
/// namespace, a read of the tables included: `EPERM`.
#[test]
fn nf_tables_refuses_its_tables_to_a_process_without_privilege() {
    let refused = asked(
        &explaining(atomos_syscall::net::netlink::NETFILTER),
        &mut Requests::default(),
        Tables,
        NLM_F_DUMP,
        |_: NfTables| {},
    )
    .expect_err("no privilege");
    assert_eq!(refused.errno(), Some(Errno::PERM.raw_os_error()));
}

/// The sockets one dump of the sockets' diagnostics lists, asked on a
/// socket of that family and read to the dump's end.
#[expect(
    clippy::disallowed_methods,
    reason = "its test asks the kernel over netlink, the crate's own family (ci/raw-datagram-senders.tsv)"
)]
fn diagnosed(asked: atomos_netlink::diagnostics::Asked) -> Vec<KernelSocket> {
    let socket = atomos_syscall::net::netlink::socket(
        atomos_syscall::net::netlink::SOCK_DIAG,
        Waiting::Returns,
    )
    .expect("a socket of the sockets' diagnostics");
    atomos_syscall::net::bind(&socket, &SocketAddrNetlink::new(0, 0)).expect("bound");
    let request = Requests::default().framed(asked.request(), NLM_F_DUMP);
    atomos_syscall::net::sendto(&socket, request.bytes(), &SocketAddrNetlink::new(0, 0))
        .expect("sent");
    let mut answer = request.answer();
    let mut buffer = vec![0; 64 * 1024];
    let mut found = Vec::new();
    loop {
        let size = atomos_syscall::net::recv(&socket, &mut buffer, RecvFlags::empty())
            .expect("the kernel's answer, queued before this receive")
            .length;
        let heard = answer
            .read(&buffer[..size], |message: Diagnostics| {
                found.extend(asked.socket(&message));
            })
            .unwrap_or_else(|refused| panic!("{asked:?}: {}", atomos_error::said(&refused)));
        if heard == Heard::Dumped {
            return found;
        }
    }
}

/// The inode of the socket `descriptor` holds, as its link in
/// `/proc/self/fd` names it: `socket:[<inode>]`.
fn inode_of(descriptor: &impl AsRawFd) -> u32 {
    let link = std::fs::read_link(format!("/proc/self/fd/{}", descriptor.as_raw_fd()))
        .expect("the descriptor's link");
    link.to_str()
        .and_then(|link| link.strip_prefix("socket:["))
        .and_then(|link| link.strip_suffix(']'))
        .and_then(|inode| inode.parse().ok())
        .unwrap_or_else(|| panic!("no socket's link: {}", link.display()))
}

/// Verifies: REQ-NETLINK-10. Technique: scenario. Oracle: observation.
/// Every dump of the namespace is answered to its end, and among what the
/// kernel lists are this process's own: a TCP listener in `LISTEN`, a
/// UDP socket bound and not connected (`TCP_CLOSE`), each by its inode
/// and made in one control group, and a Unix listener at an abstract name,
/// of this process's user.
#[test]
fn the_kernel_lists_this_process_s_listener_datagram_socket_and_unix_name() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("a listener");
    let datagram = UdpSocket::bind("127.0.0.1:0").expect("a datagram socket");
    let name = format!("atomos-netlink-{}", std::process::id());
    let unix = UnixListener::bind_addr(
        &std::os::unix::net::SocketAddr::from_abstract_name(name.as_bytes()).expect("a name"),
    )
    .expect("a Unix listener");
    let uid = std::fs::metadata("/proc/self").expect("this process").uid();

    let mut every = Vec::new();
    for asked in Asked::EVERY {
        every.extend(diagnosed(asked));
    }
    let inet = |inode: u32| {
        every.iter().find_map(|socket| match socket {
            KernelSocket::Inet(transport, socket) if socket.inode == inode => {
                Some((*transport, socket.clone()))
            }
            _ => None,
        })
    };
    let (transport, tcp) = inet(inode_of(&listener)).expect("the listener listed");
    assert_eq!(transport, Transport::Tcp);
    assert_eq!(tcp.local, listener.local_addr().expect("bound"));
    assert_eq!(
        (tcp.state, tcp.device, tcp.uid),
        (diagnostics::LISTEN, 0, uid)
    );
    let (transport, udp) = inet(inode_of(&datagram)).expect("the datagram socket listed");
    assert_eq!(transport, Transport::Udp);
    assert_eq!(udp.local, datagram.local_addr().expect("bound"));
    assert_eq!(udp.state, diagnostics::CLOSE);
    assert!(tcp.cgroup.is_some(), "the control group said: {tcp:?}");
    assert_eq!(tcp.cgroup, udp.cgroup, "one process's sockets, one group");

    let unix = every
        .iter()
        .find_map(|socket| match socket {
            KernelSocket::Unix(socket) if socket.inode == inode_of(&unix) => Some(socket.clone()),
            _ => None,
        })
        .expect("the Unix listener listed");
    assert_eq!(unix.name, Some(UnixName::Abstract(name.into_bytes())));
    assert_eq!(
        (unix.kind, unix.state, unix.uid),
        (1, diagnostics::LISTEN, Some(uid))
    );
}

/// Verifies: REQ-NET-845 (attack-r7-1 item 6, the lookup its claims
/// ask). Technique: scenario, the kernel as oracle. A route lookup framed
/// here is answered by the route that matched -- the loopback's address
/// by the local table's route on `lo` -- and one
/// asked of a link no namespace has is refused with the kernel's errno;
/// each answer, with its question, is the lookup fuzzer's seed, written
/// where the run blesses and read back as what it stands for otherwise.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "its test asks the kernel over netlink, the crate's own family (ci/raw-datagram-senders.tsv)"
)]
fn a_lookup_is_answered_by_the_route_that_matched_or_refused() {
    use std::net::{IpAddr, Ipv4Addr};

    use atomos_netlink::route::{Lookup, lookup_message};

    let loopback = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let corpus = format!(
        "{}/../../fuzz/corpus/read_route_lookup",
        env!("CARGO_MANIFEST_DIR")
    );
    for (seed, lookup) in [
        (
            "matched.bin",
            Lookup {
                destination: loopback,
                arriving: None,
                mark: Some(7),
            },
        ),
        (
            "refused.bin",
            Lookup {
                destination: loopback,
                arriving: Some((u32::MAX - 1, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 9)))),
                mark: None,
            },
        ),
    ] {
        // The question as the fuzzer reads it: the destination, whether it
        // arrives and is marked, the link, the source and the mark.
        let mut question = Vec::new();
        question.extend(Ipv4Addr::LOCALHOST.octets());
        question.push(u8::from(lookup.arriving.is_some()) | (u8::from(lookup.mark.is_some()) << 1));
        let (link, source) = lookup
            .arriving
            .unwrap_or((0, IpAddr::V4(Ipv4Addr::UNSPECIFIED)));
        question.extend(link.to_ne_bytes());
        let IpAddr::V4(source) = source else {
            panic!("an IPv4 source");
        };
        question.extend(source.octets());
        question.extend(lookup.mark.unwrap_or(0).to_ne_bytes());
        let socket = route();
        let request = Requests::default().framed(
            RouteNetlinkMessage::GetRoute(lookup_message(&lookup)),
            NLM_F_ACK,
        );
        atomos_syscall::net::sendto(&socket, request.bytes(), &SocketAddrNetlink::new(0, 0))
            .expect("sent");
        let mut buffer = vec![0; 64 * 1024];
        let size = atomos_syscall::net::recv(&socket, &mut buffer, RecvFlags::empty())
            .expect("the kernel's answer, queued before this receive")
            .length;
        let datagram = &buffer[..size];
        // What an answer says, read as the first request of a socket's,
        // which the seed's answer is: the kernel's refusal, or the route
        // that matched -- for the loopback's address, the local table's
        // route of type local, said of `main` where the namespace has no
        // rule of its own, as the kernel then keeps the two tables merged.
        let said = |answered: &[u8]| -> String {
            let mut answer = Requests::default()
                .framed(
                    RouteNetlinkMessage::GetRoute(lookup_message(&lookup)),
                    NLM_F_ACK,
                )
                .answer();
            let mut routes = Vec::new();
            let read = answer.read(answered, |message: RouteNetlinkMessage| {
                if let RouteNetlinkMessage::NewRoute(message) = message {
                    routes.extend(atomos_netlink::route::route(&message));
                }
            });
            match (read, routes.as_slice()) {
                (Err(refused), _) => format!("refused, errno {:?}", refused.errno()),
                (Ok(Heard::Continues), [route])
                    if route.destination.address() == loopback
                        && route.kind == 2
                        && matches!(route.table, 254 | 255) =>
                {
                    "the local route of the loopback's address".to_owned()
                }
                (heard, routes) => format!("{heard:?}: {routes:?}"),
            }
        };
        let answered = said(datagram);
        assert_eq!(
            answered,
            if lookup.arriving.is_some() {
                format!("refused, errno {:?}", Some(Errno::NODEV.raw_os_error()))
            } else {
                "the local route of the loopback's address".to_owned()
            },
            "{seed}"
        );
        // The seed: the question and the answer, held as what they say --
        // the answer's sequence number and port are the socket's own.
        atomos_testkit::golden::held_by(
            format!("{corpus}/{seed}"),
            [question.as_slice(), datagram].concat(),
            |kept| {
                let (asked, kept) = kept.split_at_checked(question.len())?;
                let kept = said(kept);
                Some(if asked == question.as_slice() && kept == answered {
                    atomos_testkit::golden::Judged::Alike(format!("{seed}: {answered}"))
                } else {
                    atomos_testkit::golden::Judged::Differs(format!(
                        "{seed}: the seed says {kept}, the kernel {answered}"
                    ))
                })
            },
        );
    }
}
