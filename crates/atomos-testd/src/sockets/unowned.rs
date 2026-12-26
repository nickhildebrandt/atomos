// SPDX-License-Identifier: Apache-2.0

//! The socket `sockets-attributed`'s breaker leaves no process holding
//! (roadmap M3.170): a VXLAN device, whose UDP socket the kernel keeps for
//! it, made and taken away by the daemon itself over route netlink -- the
//! one way every image that carries the claim has, as an image need carry
//! no `ip` (the effect run of 2026-12-26: a virtual machine's image and the
//! manual's first image could not be broken by `ip link add`).
//!
//! - `vxlan <name> <identifier> <port>`: the device made and brought up, its
//!   socket at `port` on the loopback; run as a service that then ends, so
//!   that the control group the socket was made in is gone.
//! - `unlink <name>`: the device taken away.

use std::net::Ipv4Addr;

use atomos_netlink::{Heard, LinkMessage, Requests, RouteNetlinkMessage};
use atomos_syscall::net::RecvFlags;
use atomos_syscall::net::netlink::{ROUTE, SocketAddrNetlink};
use netlink_packet_route::link::{
    InfoData, InfoKind, InfoVxlan, LinkAttribute, LinkFlags, LinkInfo,
};

/// A request acknowledged (`NLM_F_ACK`).
const ACKNOWLEDGED: u16 = 0x4;

/// A request that makes what is not there, and nothing that is
/// (`NLM_F_CREATE`, `NLM_F_EXCL`), acknowledged.
const MADE: u16 = ACKNOWLEDGED | 0x400 | 0x200;

/// The request that makes `name`, a VXLAN device of network identifier
/// `identifier`, up, whose UDP socket the kernel holds at `port` on the
/// loopback.
pub(crate) fn made(name: &str, identifier: u32, port: u16) -> RouteNetlinkMessage {
    let mut message = LinkMessage::default();
    message.header.flags = LinkFlags::Up;
    message.header.change_mask = LinkFlags::Up;
    message
        .attributes
        .push(LinkAttribute::IfName(name.to_owned()));
    message.attributes.push(LinkAttribute::LinkInfo(vec![
        LinkInfo::Kind(InfoKind::Vxlan),
        LinkInfo::Data(InfoData::Vxlan(vec![
            InfoVxlan::Id(identifier),
            InfoVxlan::Port(port),
            InfoVxlan::Local(Ipv4Addr::LOCALHOST),
        ])),
    ]));
    RouteNetlinkMessage::NewLink(message)
}

/// The request that takes the device `name` away.
pub(crate) fn removed(name: &str) -> RouteNetlinkMessage {
    let mut message = LinkMessage::default();
    message
        .attributes
        .push(LinkAttribute::IfName(name.to_owned()));
    RouteNetlinkMessage::DelLink(message)
}

/// `message` asked of the kernel with `flags`, and its acknowledgement
/// read: route netlink answers a request before the call that sent it
/// returns, so the answer is read without waiting.
///
/// # Errors
///
/// The kernel's refusal, or why it could not be asked.
fn asked(message: RouteNetlinkMessage, flags: u16) -> Result<(), std::io::Error> {
    let socket = super::machine::netlink(ROUTE)?;
    let request = Requests::default().framed(message, flags);
    atomos_syscall::net::sendto(&socket, request.bytes(), &SocketAddrNetlink::new(0, 0))?;
    let mut answer = request.answer();
    let mut buffer = vec![0_u8; super::machine::PART];
    let mut heard = Heard::Continues;
    while heard == Heard::Continues {
        let (copied, whole) = atomos_syscall::net::recv(
            &socket,
            &mut buffer,
            RecvFlags::DONTWAIT | RecvFlags::TRUNC,
        )?;
        let copied = super::machine::held_whole(copied, whole)?;
        heard = answer
            .read(&buffer[..copied], |_: RouteNetlinkMessage| {})
            .map_err(std::io::Error::other)?;
    }
    Ok(())
}

/// `vxlan <name> <identifier> <port>` and `unlink <name>`, by `verb`: done,
/// or why not.
///
/// # Errors
///
/// Words that are not the verb's, or the kernel's refusal.
pub(crate) fn verb(verb: &str, arguments: &[String]) -> Result<(), String> {
    match (verb, arguments) {
        ("vxlan", [name, identifier, port]) => match (identifier.parse(), port.parse()) {
            (Ok(identifier), Ok(port)) => asked(made(name, identifier, port), MADE)
                .map_err(|error| atomos_error::said(&error)),
            _ => Err(format!("{identifier} {port}: no identifier and port")),
        },
        ("unlink", [name]) => {
            asked(removed(name), ACKNOWLEDGED).map_err(|error| atomos_error::said(&error))
        }
        _ => Err("vxlan <name> <identifier> <port>, or unlink <name>".to_owned()),
    }
}

#[cfg(test)]
mod tests {
    use atomos_netlink::{LinkMessage, RouteNetlinkMessage};
    use netlink_packet_route::link::{
        InfoData, InfoKind, InfoVxlan, LinkAttribute, LinkFlags, LinkInfo,
    };

    use super::{ACKNOWLEDGED, asked, made, removed, verb};

    fn words(said: &[&str]) -> Vec<String> {
        said.iter().map(|word| (*word).to_owned()).collect()
    }

    /// Verifies: M3.170 (`sockets-attributed` broken on every image that
    /// carries it). Technique: partition (the device made; the device taken
    /// away). Oracle: rtnetlink(7) and the kernel's `vxlan` attributes
    /// (`IFLA_VXLAN_ID`, `IFLA_VXLAN_PORT`, `IFLA_VXLAN_LOCAL`), as
    /// `ip link add <name> up type vxlan id <id> dstport <port> local
    /// 127.0.0.1` asks them.
    #[test]
    fn the_breaker_s_device_is_asked_as_ip_link_would_ask_it() {
        let RouteNetlinkMessage::NewLink(link) = made("atomos-broken", 4242, 4799) else {
            panic!("a new link");
        };
        assert_eq!(link.header.flags, LinkFlags::Up);
        assert_eq!(link.header.change_mask, LinkFlags::Up);
        assert_eq!(
            link.attributes,
            [
                LinkAttribute::IfName("atomos-broken".to_owned()),
                LinkAttribute::LinkInfo(vec![
                    LinkInfo::Kind(InfoKind::Vxlan),
                    LinkInfo::Data(InfoData::Vxlan(vec![
                        InfoVxlan::Id(4242),
                        InfoVxlan::Port(4799),
                        InfoVxlan::Local(std::net::Ipv4Addr::LOCALHOST),
                    ])),
                ]),
            ]
        );
        let RouteNetlinkMessage::DelLink(gone) = removed("atomos-broken") else {
            panic!("a link taken away");
        };
        assert_eq!(
            gone.attributes,
            [LinkAttribute::IfName("atomos-broken".to_owned())]
        );
    }

    /// Verifies: M3.170. Technique: partition of the verbs' words (none,
    /// no number, too many) and fault injection (asked without the right to
    /// make or take a device, as a test runs, or a name no device may have).
    /// Oracle: the kernel refuses a link's change to a process without
    /// `CAP_NET_ADMIN` (rtnetlink(7)), and a name longer than `IFNAMSIZ`
    /// to anyone.
    #[test]
    fn a_verb_without_its_words_or_refused_by_the_kernel_fails() {
        let usage = "vxlan <name> <identifier> <port>, or unlink <name>";
        for (said, arguments, why) in [
            ("vxlan", &[][..], usage),
            ("unlink", &[], usage),
            ("unlink", &["a", "b"], usage),
            (
                "vxlan",
                &["atomos-broken", "x", "4799"],
                "x 4799: no identifier and port",
            ),
            (
                "vxlan",
                &["atomos-broken", "4242", "65536"],
                "4242 65536: no identifier and port",
            ),
        ] {
            assert_eq!(
                verb(said, &words(arguments)),
                Err(why.to_owned()),
                "{said} {arguments:?}"
            );
        }
        // A name longer than a device's may be, which the kernel refuses
        // whoever asks: no device is made or taken away by a test.
        for (said, arguments) in [
            (
                "vxlan",
                &["atomos-broken-name-too-long", "4242", "4799"][..],
            ),
            ("unlink", &["atomos-broken-name-too-long"]),
        ] {
            assert!(
                verb(said, &words(arguments)).is_err(),
                "{said} {arguments:?}"
            );
        }
    }

    /// Verifies: M3.170 (the device's request answered and acknowledged).
    /// Technique: scenario -- a request of the route family every process
    /// may make, the loopback asked for by its name, acknowledged.
    /// Oracle: netlink(7): `NLM_F_ACK` has the kernel acknowledge a request
    /// once it answered it.
    #[test]
    fn a_request_the_kernel_answers_ends_at_its_acknowledgement() {
        let mut loopback = LinkMessage::default();
        loopback
            .attributes
            .push(LinkAttribute::IfName("lo".to_owned()));
        assert!(
            asked(RouteNetlinkMessage::GetLink(loopback), ACKNOWLEDGED).is_ok(),
            "the loopback, asked for"
        );
    }
}
