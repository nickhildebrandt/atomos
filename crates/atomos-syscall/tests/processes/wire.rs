// SPDX-License-Identifier: Apache-2.0

//! The lab's wires: virtual cards made over route netlink, in the child's
//! network namespace, for the tests of `net` and `net::sockopt` that need
//! a card of a name and a peer that hears what it sends.

use atomos_error::said;
use atomos_syscall::event::{PollFd, PollFlags, poll};
use atomos_syscall::net::netdevice::name_to_index;
use atomos_syscall::net::netlink::{self, ROUTE, SocketAddrNetlink};
use atomos_syscall::net::{AddressFamily, RecvFlags, SocketType, Waiting, bind, recv, sendto};
use atomos_syscall::time::Timespec;
use atomos_testkit::timeout::Timeout;

/// A route netlink attribute, `struct nlattr` and its value, padded to four
/// bytes as rtnetlink(7) aligns one.
pub(crate) fn attribute(kind: u16, value: &[u8]) -> Vec<u8> {
    let length = u16::try_from(4 + value.len()).unwrap_or(u16::MAX);
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&length.to_ne_bytes());
    bytes.extend_from_slice(&kind.to_ne_bytes());
    bytes.extend_from_slice(value);
    bytes.resize(bytes.len().next_multiple_of(4), 0);
    bytes
}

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
    let (put, _) = recv(&socket, &mut answer, RecvFlags::empty())
        .map_err(|error| format!("RTM_NEWLINK answered: {}", said(&error)))?;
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
    let (put, _) = recv(&socket, &mut answer, RecvFlags::empty())
        .map_err(|error| format!("RTM_GETLINK answered: {}", said(&error)))?;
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
        if kind == OPERATIONAL_STATE {
            return Ok(answer.get(at + 4).copied());
        }
        at += length.next_multiple_of(4);
    }
    Ok(None)
}

/// `IFLA_OPERSTATE` (`if_link.h`) and `IF_OPER_UP` (`if.h`), held to the
/// kernel's by `the_wire_s_attributes_are_the_kernel_s`.
pub(crate) const OPERATIONAL_STATE: u16 = 16;
pub(crate) const OPERATIONAL: u8 = 6;

/// `IFLA_IFNAME`, `IFLA_LINKINFO`, `IFLA_INFO_KIND`, `IFLA_INFO_DATA`
/// (`if_link.h`) and `VETH_INFO_PEER` (`veth.h`): the attributes of a wire,
/// held to the kernel's by `the_wire_s_attributes_are_the_kernel_s` -- the
/// last, which linux-raw-sys does not carry, by the kernel making the
/// wire's second card by it.
pub(crate) const NAME: u16 = 3;
pub(crate) const LINK_INFORMATION: u16 = 18;
pub(crate) const KIND: u16 = 1;
pub(crate) const DATA: u16 = 2;
const PEER: u16 = 1;

/// Two virtual cards made in the caller's network namespace, the ends of
/// one wire (veth(4)): what one sends, the other receives; both up and
/// operational, so that a frame sent on one is never dropped. Why not, where
/// they were not made -- the caller needs `CAP_NET_ADMIN` there, a network
/// namespace of a user namespace of its own.
pub(crate) fn made(one: &str, other: &str) -> Result<(), String> {
    const CREATE_EXCLUSIVE: u16 = 0x400 | 0x200;
    let named = |name: &str| attribute(NAME, format!("{name}\0").as_bytes());
    let peer = [link_message(0, 0, 0), named(other)].concat();
    let information = [
        attribute(KIND, b"veth\0"),
        attribute(DATA, &attribute(PEER, &peer)),
    ]
    .concat();
    let body = [
        link_message(0, 0, 0),
        named(one),
        attribute(LINK_INFORMATION, &information),
    ]
    .concat();
    let up = libc::IFF_UP.cast_unsigned();
    let probe = atomos_syscall::net::socket(AddressFamily::INET, SocketType::DGRAM, None)
        .map_err(|error| format!("a probe: {}", said(&error)))?;
    let index = |name: &str| {
        name_to_index(&probe, name)
            .ok()
            .and_then(|index| i32::try_from(index).ok())
            .ok_or_else(|| format!("no card {name}"))
    };
    // Up, then operational: the kernel's link watch, a worker of its own,
    // sees the carrier and only then holds the card operational and gives
    // it the queue its frames leave by -- until then a frame sent is
    // dropped, counted as the card's, though its send succeeds. It does
    // both under the routing lock, which a request taken after the card is
    // seen operational waits for: once that request is answered, the
    // queue is the card's. `IFF_RUNNING` does not tell: a wire's card is
    // registered before its carrier is taken away, in no state the link
    // watch has written, which `IFF_RUNNING` reads as running from the
    // moment the card is up (a frame lost so, 2026-12-24, one run in four
    // under the whole program). The kernel announces each change of a card
    // to RTMGRP_LINK: a card not yet operational is looked at again once an
    // announcement came, within the bound of an answer in all.
    let announced = netlink::socket(ROUTE, Waiting::Returns)
        .map_err(|error| format!("a socket of announcements: {}", said(&error)))?;
    bind(&announced, &SocketAddrNetlink::new(0, 1))
        .map_err(|error| format!("RTMGRP_LINK joined: {}", said(&error)))?;
    let deadline = std::time::Instant::now() + Timeout::Answer.duration();
    let operational_soon = |name: &str| -> Result<(), String> {
        loop {
            if operational_state(index(name)?)? == Some(OPERATIONAL) {
                return Ok(());
            }
            let left = deadline.saturating_duration_since(std::time::Instant::now());
            let mut watched = [PollFd::new(&announced, PollFlags::IN)];
            if left.is_zero() || poll(&mut watched, Some(&Timespec::from(left))) != Ok(1) {
                return Err(format!(
                    "{name} not operational within {:?}",
                    Timeout::Answer
                ));
            }
            // What came is read away; the flags are asked again.
            let mut announcement = [0_u8; 4096];
            while recv(&announced, &mut announcement, RecvFlags::DONTWAIT).is_ok() {}
        }
    };
    new_link(CREATE_EXCLUSIVE, &body)?;
    for name in [one, other] {
        new_link(0, &link_message(index(name)?, up, up))?;
    }
    for name in [one, other] {
        operational_soon(name)?;
        new_link(0, &link_message(index(name)?, up, up))?;
    }
    Ok(())
}
