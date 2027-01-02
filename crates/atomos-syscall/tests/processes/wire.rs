// SPDX-License-Identifier: MIT OR Apache-2.0

//! The lab's wires: virtual cards made in the child's network namespace,
//! by the test harness's one way, for the tests of `net` and
//! `net::sockopt` that need a card of a name and a peer that hears what it
//! sends; and a card's link changed and its operational state read over
//! route netlink.

use atomos_error::said;
use atomos_syscall::net::netlink::{self, ROUTE, SocketAddrNetlink};
use atomos_syscall::net::{RecvFlags, Waiting, recv, sendto};

/// A `struct ifinfomsg` of the card `index` -- nought for one to be made
/// -- with `flags` changed where `change` says.
pub(crate) fn link_message(index: i32, flags: u32, change: u32) -> Vec<u8> {
    let mut bytes = vec![0_u8; 4];
    bytes.extend_from_slice(&index.to_ne_bytes());
    bytes.extend_from_slice(&flags.to_ne_bytes());
    bytes.extend_from_slice(&change.to_ne_bytes());
    bytes
}

/// `RTM_NEWLINK` of `body`, with `flags` beside `NLM_F_REQUEST | NLM_F_ACK`,
/// sent to the kernel over a socket of the caller's network namespace; why
/// not, where the kernel did not answer that it did it.
#[expect(
    clippy::disallowed_methods,
    reason = "its tests send the datagrams, netlink requests and frames the module's calls are judged by (ci/raw-datagram-senders.tsv)"
)]
pub(crate) fn new_link(flags: u16, body: &[u8]) -> Result<(), String> {
    const REQUEST_AND_ACK: u16 = 0x1 | 0x4;
    let mut message = Vec::new();
    let length = u32::try_from(16 + body.len()).unwrap_or(u32::MAX);
    message.extend_from_slice(&length.to_ne_bytes());
    message.extend_from_slice(&libc::RTM_NEWLINK.to_ne_bytes());
    message.extend_from_slice(&(REQUEST_AND_ACK | flags).to_ne_bytes());
    message.extend_from_slice(&[0; 8]);
    message.extend_from_slice(body);
    let socket = netlink::socket(ROUTE, Waiting::Blocks)
        .map_err(|error| format!("a route netlink socket: {}", said(&error)))?;
    let kernel = SocketAddrNetlink::new(0, 0);
    sendto(&socket, &message, &kernel)
        .map_err(|error| format!("RTM_NEWLINK sent: {}", said(&error)))?;
    let mut answer = [0_u8; 512];
    let put = recv(&socket, &mut answer, RecvFlags::empty())
        .map_err(|error| format!("RTM_NEWLINK answered: {}", said(&error)))?
        .length;
    // The answer is an `NLMSG_ERROR` whose error, after its header, is
    // nought where the kernel did what it was asked.
    if put >= 20 && answer[16..20] == [0; 4] {
        Ok(())
    } else {
        Err(format!("RTM_NEWLINK refused: {:?}", &answer[..put.min(20)]))
    }
}

/// `RTM_GETLINK` of the card `index`: the RFC 2863 operational state the
/// kernel holds it in, its `IFLA_OPERSTATE` -- one of `IF_OPER_*` (`if.h`)
/// -- or `None` where no answer of a link said one, an `NLMSG_ERROR` for a
/// card that is not there among them. Why not, where the kernel could not
/// be asked.
#[expect(
    clippy::disallowed_methods,
    reason = "its tests send the datagrams, netlink requests and frames the module's calls are judged by (ci/raw-datagram-senders.tsv)"
)]
pub(crate) fn operational_state(index: i32) -> Result<Option<u8>, String> {
    const REQUEST: u16 = 0x1;
    let body = link_message(index, 0, 0);
    let mut message = Vec::new();
    let length = u32::try_from(16 + body.len()).unwrap_or(u32::MAX);
    message.extend_from_slice(&length.to_ne_bytes());
    message.extend_from_slice(&libc::RTM_GETLINK.to_ne_bytes());
    message.extend_from_slice(&REQUEST.to_ne_bytes());
    message.extend_from_slice(&[0; 8]);
    message.extend_from_slice(&body);
    let socket = netlink::socket(ROUTE, Waiting::Blocks)
        .map_err(|error| format!("a route netlink socket: {}", said(&error)))?;
    sendto(&socket, &message, &SocketAddrNetlink::new(0, 0))
        .map_err(|error| format!("RTM_GETLINK sent: {}", said(&error)))?;
    let mut answer = [0_u8; 8192];
    let put = recv(&socket, &mut answer, RecvFlags::empty())
        .map_err(|error| format!("RTM_GETLINK answered: {}", said(&error)))?
        .length;
    let answer = &answer[..put];
    let half = |at: usize| {
        answer
            .get(at..at + 2)
            .map(|two| u16::from_ne_bytes([two[0], two[1]]))
    };
    if half(4) != Some(libc::RTM_NEWLINK) {
        return Ok(None);
    }
    // The card's attributes follow the header and its `struct ifinfomsg`,
    // each padded to four bytes.
    let mut at = 32;
    while let (Some(length), Some(kind)) = (half(at), half(at + 2)) {
        let length = usize::from(length);
        if length < 4 {
            break;
        }
        if kind == libc::IFLA_OPERSTATE {
            return Ok(answer.get(at + 4).copied());
        }
        at += length.next_multiple_of(4);
    }
    Ok(None)
}

/// Two virtual cards made in the caller's network namespace, the ends of
/// one wire (veth(4)): what one sends, the other receives; both up and
/// transmitting as the one rule of atomos says
/// (`atomos_testkit::card::transmitting`, REQ-NETLINK-9), so that a frame
/// sent on one is never dropped. Why not, where they were not made -- the
/// caller needs `CAP_NET_ADMIN` there, a network namespace of a user
/// namespace of its own.
pub(crate) fn made(one: &str, other: &str) -> Result<(), String> {
    use atomos_testkit::card;
    card::wire(one, other)
        .and_then(|()| card::up(one))
        .and_then(|()| card::up(other))
        .and_then(|()| card::transmitting(one))
        .and_then(|()| card::transmitting(other))
        .map_err(|error| format!("the wire of {one} and {other}: {}", said(&error)))
}
