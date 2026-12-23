// SPDX-License-Identifier: Apache-2.0

//! The kernel's own answers, framed and read by `atomos-netlink`: a request
//! sent on a route netlink socket of the test's network namespace, and what
//! the kernel says to it -- a dump of its links, and a refusal with its
//! errno.
//!
//! Nothing is waited for: the kernel queues the first part of an answer
//! within the `sendto` that asks for it (`netlink_unicast` runs the
//! handler in the sender's context) and each further part of a dump within
//! the receive before it (`netlink_recvmsg` calls `netlink_dump`), so the
//! socket never blocks, and an answer the reader never ends fails at once
//! as nothing come -- no timeout to set (CONTRIBUTING §5d rules 35, 38).

use std::os::fd::OwnedFd;

use atomos_netlink::{Error, Heard, Requests};
use atomos_syscall::net::netlink::SocketAddrNetlink;
use atomos_syscall::net::{RecvFlags, Waiting};
use atomos_syscall_process::Errno;
use netlink_packet_core::NLM_F_DUMP;
use netlink_packet_route::RouteNetlinkMessage;
use netlink_packet_route::link::LinkMessage;

/// A route netlink socket, bound, whose calls never wait.
fn route() -> OwnedFd {
    let socket =
        atomos_syscall::net::netlink::socket(atomos_syscall::net::netlink::ROUTE, Waiting::Returns)
            .expect("a route netlink socket");
    atomos_syscall::net::bind(&socket, &SocketAddrNetlink::new(0, 0)).expect("bound");
    socket
}

/// Sends `message` with `flags` (`NLM_F_REQUEST` is the framer's) and reads
/// its answer to its end, handing each message of it to `each`.
fn asked(
    socket: &OwnedFd,
    requests: &mut Requests,
    message: RouteNetlinkMessage,
    flags: u16,
    mut each: impl FnMut(RouteNetlinkMessage),
) -> Result<Heard, Error> {
    let request = requests.framed(message, flags);
    atomos_syscall::net::sendto(socket, request.bytes(), &SocketAddrNetlink::new(0, 0))
        .expect("sent");
    let mut answer = request.answer();
    let mut buffer = vec![0; 64 * 1024];
    loop {
        let (size, _) = atomos_syscall::net::recv(socket, &mut buffer, RecvFlags::empty())
            .expect("the kernel's answer, queued before this receive");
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
        |_| {},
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
        |_| {},
    )
    .expect_err("no such link");
    assert_eq!(refused.errno(), Some(Errno::NODEV.raw_os_error()));
}
