// SPDX-License-Identifier: Apache-2.0

//! What the kernel says of the machine's interfaces and of the route it
//! takes: the claims `link-held` and `route-taken` (docs/boot/testd.md),
//! and the XDP program a link runs, which `xdp-attached` asks (`ingress`),
//! asked of the kernel over a route netlink socket (rtnetlink(7)), each
//! request framed and its answer read by `atomos-netlink` (decision 0312).
//! iproute2 leaves the image with Debian (decision 0300; archreview-r27
//! R27-4), so the daemon asks the kernel itself rather than a program that
//! prints what the kernel said.
//!
//! Nothing is waited for: the kernel queues an answer within the `sendto`
//! that asks for it and each further part of a dump within the receive
//! before it (the reasoning of `atomos-netlink`'s kernel test), so the
//! socket never blocks, and an answer that never ends fails at once as
//! nothing come.

use std::net::IpAddr;
use std::os::fd::OwnedFd;

use atomos_error::said;
use atomos_ip_address::Prefix;
use atomos_netlink::attributes::{self, Malformed, Writer};
use atomos_netlink::route::{
    AddressMessage, KernelRoute, LinkMessage, RouteMessage, RouteNetlinkMessage, address_family,
    link_attribute, route_attribute,
};
use atomos_netlink::{Heard, Interrupted, Requests, flags};
use atomos_syscall::net::netlink::SocketAddrNetlink;
use atomos_syscall::net::{RecvFlags, Waiting};
use atomos_test_world::claim::{Addressed, LinkLayer};

use crate::answer::Answer;

/// The link layer type of a PPP session's link (`ARPHRD_PPP`,
/// `linux/if_arp.h`), read from the link message's header (`ifi_type`):
/// `atomos-netlink`'s reader of a link says what it is by its kind, which
/// a PPP session's link, made by no `IFLA_INFO_KIND`, does not have.
const PPP: u16 = 512;

/// A link's XDP programs, nested (`IFLA_XDP`, `linux/if_link.h`): read here
/// alone, as no other reader of a link asks what program runs on it.
const XDP: u16 = 43;

/// Of a link's [`XDP`]: the id of the program its driver runs
/// (`IFLA_XDP_DRV_PROG_ID`).
const XDP_NATIVE: u16 = 5;

/// Of a link's [`XDP`]: the id of the program the kernel runs on its
/// socket buffers, generically (`IFLA_XDP_SKB_PROG_ID`).
const XDP_GENERIC: u16 = 6;

/// The answer to a `link-held` claim of `interface`, from the kernel's
/// route netlink: its link `layer` says, and its addresses `address` says.
pub(crate) fn about_link(interface: &str, layer: LinkLayer, address: &Addressed) -> Answer {
    match asked(|kernel| kernel.held(interface)) {
        Ok((link, addresses)) => judged_link(interface, link, &addresses, layer, address),
        Err(why) => Answer::Failed(format!("the kernel's {interface}: {why}")),
    }
}

/// The answer to a `route-taken` claim of the way to `destination`, from
/// the kernel's route netlink: by `interface`, through `gateway` where it
/// names one.
pub(crate) fn about_route(destination: &str, interface: &str, gateway: Option<&str>) -> Answer {
    let Ok(destination) = destination.parse::<IpAddr>() else {
        return Answer::Failed(format!("{destination:?} is no address"));
    };
    let taken = asked(|kernel| kernel.taken(destination, interface));
    routed(destination, interface, gateway, taken)
}

/// The answer to a claim of the route to `destination`, where the kernel
/// said `taken` -- or why it said nothing.
fn routed(
    destination: IpAddr,
    interface: &str,
    gateway: Option<&str>,
    taken: Asked<Taken>,
) -> Answer {
    match taken {
        Ok(taken) => judged_route(destination, interface, gateway, &taken),
        Err(why) => Answer::Failed(format!("the kernel's route to {destination}: {why}")),
    }
}

/// A link as the kernel says it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Link {
    /// Its index.
    index: u32,
    /// Its name.
    name: String,
    /// Whether its carrier is up: `IFF_LOWER_UP`.
    carrier: bool,
    /// Whether it is a PPP session's: `ARPHRD_PPP`.
    session: bool,
}

/// An address of a link as the kernel says it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Address {
    /// The address and its prefix, as the schema writes it: `10.0.0.1/24`.
    prefix: String,
    /// Whether it is an IPv4 address.
    four: bool,
    /// Whether its scope is global (`RT_SCOPE_UNIVERSE`).
    global: bool,
}

/// The way the kernel takes to an address: the link it leaves by, and the
/// router it goes through where it names one.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Taken {
    /// The link of the route's `RTA_OIF`, where it has one.
    link: Option<Link>,
    /// The route's `RTA_GATEWAY`.
    gateway: Option<IpAddr>,
    /// The link the claim names, where the kernel has it.
    named: Option<Link>,
}

/// Whether `link` and `addresses` are what a `link-held` claim of
/// `interface` says: its `layer`, its carrier or a session's, and its
/// `address`, a global one, none or an address with its prefix.
fn judged_link(
    interface: &str,
    link: Option<Link>,
    addresses: &[Address],
    layer: LinkLayer,
    address: &Addressed,
) -> Answer {
    let Some(link) = link else {
        return Answer::Failed(format!("the kernel has no interface {interface}"));
    };
    let layered = match layer {
        LinkLayer::Carrier => link.carrier,
        LinkLayer::Session => link.session,
    };
    if !layered {
        return Answer::Failed(match layer {
            LinkLayer::Carrier => format!("{interface} has no carrier"),
            LinkLayer::Session => format!("{interface} is no PPP session's link"),
        });
    }
    let held: Vec<&str> = addresses
        .iter()
        .map(|address| address.prefix.as_str())
        .collect();
    let holds = match address {
        Addressed::Global => addresses.iter().any(|found| found.four && found.global),
        Addressed::Nothing => addresses.is_empty(),
        Addressed::Exactly(exactly) => {
            let exactly = exactly.to_string();
            addresses
                .iter()
                .any(|found| found.four && found.prefix == exactly)
        }
    };
    if holds {
        return Answer::Ok(crate::answer::value(held.join(" ")));
    }
    let wanted = match address {
        Addressed::Global => "an IPv4 address of global scope".to_owned(),
        Addressed::Nothing => "no address".to_owned(),
        Addressed::Exactly(exactly) => exactly.to_string(),
    };
    Answer::Failed(if held.is_empty() {
        format!("{interface} holds no address, not {wanted}")
    } else {
        format!("{interface} holds {}, not {wanted}", held.join(" "))
    })
}

/// Whether the way the kernel takes to `destination` is what a
/// `route-taken` claim says: by `interface`, through `gateway` where it
/// names one.
fn judged_route(
    destination: IpAddr,
    interface: &str,
    gateway: Option<&str>,
    taken: &Taken,
) -> Answer {
    let Some(named) = &taken.named else {
        return Answer::Failed(format!("the kernel has no interface {interface}"));
    };
    let by = taken
        .link
        .as_ref()
        .map_or("no interface", |link| link.name.as_str());
    if taken.link.as_ref().map(|link| link.index) != Some(named.index) {
        return Answer::Failed(format!(
            "the kernel's route to {destination} leaves by {by}, not by {interface}"
        ));
    }
    let through = taken.gateway.map(|gateway| gateway.to_string());
    match (gateway, through) {
        (None, _) => Answer::Ok(crate::answer::value(by)),
        (Some(wanted), Some(through)) if through == wanted => {
            Answer::Ok(crate::answer::value(format!("{by} through {through}")))
        }
        (Some(wanted), through) => Answer::Failed(format!(
            "the kernel's route to {destination} by {interface} goes through {}, not {wanted}",
            through.as_deref().unwrap_or("no router")
        )),
    }
}

/// The interface, by its name, the kernel routes a packet to `destination`
/// by -- what `ip route get` says after `dev`: the way out the machine
/// reaches the world by (Q-272; `way`).
pub(crate) fn way_to(destination: IpAddr) -> Result<String, String> {
    named_way(
        destination,
        asked(|kernel| kernel.route(destination)).map(|(link, _)| link),
    )
}

/// The name of the link a route to `destination` was `found` to leave by,
/// or why there is none.
fn named_way(destination: IpAddr, found: Asked<Option<Link>>) -> Result<String, String> {
    match found {
        Ok(Some(link)) => Ok(link.name),
        Ok(None) => Err(format!(
            "no route to {destination}: the kernel's route names no interface"
        )),
        Err(why) => Err(format!("no route to {destination}: {why}")),
    }
}

/// The id of the XDP program the kernel runs on `interface`, natively or
/// generically -- what `ip -details link show` says after `prog/xdp id` or
/// `prog/xdpgeneric id`: none where it runs none so.
///
/// # Errors
///
/// Why the kernel did not say, or that it has no such interface.
pub(crate) fn xdp_attached(interface: &str) -> Result<Option<u32>, String> {
    let described = asked(|kernel| kernel.described(by_name(interface)?))?;
    let link = described.ok_or_else(|| format!("the kernel has no interface {interface}"))?;
    attached(&link).map_err(|malformed| format!("the kernel's {interface}: {}", said(&malformed)))
}

/// What a request asks of the kernel, or why it was not answered.
type Asked<T> = Result<T, String>;

/// What the kernel's refusal of `what` says, whole.
fn refused(what: &'static str) -> impl Fn(atomos_syscall_process::Errno) -> String {
    move |error| format!("{what}: {}", said(&error))
}

/// `question` asked on a route netlink socket of the daemon's own.
fn asked<T>(question: impl FnOnce(&mut Kernel) -> Asked<T>) -> Asked<T> {
    let socket =
        atomos_syscall::net::netlink::socket(atomos_syscall::net::netlink::ROUTE, Waiting::Returns)
            .map_err(refused("no route netlink socket"))?;
    atomos_syscall::net::bind(&socket, &SocketAddrNetlink::new(0, 0))
        .map_err(refused("the route netlink socket is not bound"))?;
    question(&mut Kernel {
        socket,
        requests: Requests::default(),
    })
}

/// A route netlink socket and the requests framed on it.
struct Kernel {
    socket: OwnedFd,
    requests: Requests,
}

impl Kernel {
    /// `message` sent with `flags`, and each message of its answer handed to
    /// `each`, to its end: a dump's, or its acknowledgement. The answer read,
    /// which says whether the kernel changed what it dumped meanwhile.
    #[expect(
        clippy::disallowed_methods,
        reason = "asks the kernel's route family for a link's state and the route it takes to an address, a netlink request: without it a link-held or route-taken claim would be judged by a program's words, not the kernel's answer (ci/raw-datagram-senders.tsv)"
    )]
    fn exchanged(
        &mut self,
        message: &RouteNetlinkMessage,
        flags: u16,
        mut each: impl FnMut(RouteNetlinkMessage),
    ) -> Result<atomos_netlink::Answer, atomos_netlink::Error> {
        let request = self.requests.framed(message, flags);
        atomos_syscall::net::sendto(&self.socket, request.bytes(), &SocketAddrNetlink::new(0, 0))
            .map_err(unsent)?;
        let mut answer = request.answer();
        let mut buffer = vec![0; 64 * 1024];
        loop {
            let (size, _) =
                atomos_syscall::net::recv(&self.socket, &mut buffer, RecvFlags::empty())
                    .map_err(unsent)?;
            if answer.read(&buffer[..size], &mut each)? != Heard::Continues {
                return Ok(answer);
            }
        }
    }

    /// The link `interface` and its addresses, as the kernel has them now;
    /// no link where it has none of that name.
    fn held(&mut self, interface: &str) -> Asked<(Option<Link>, Vec<Address>)> {
        let Some(link) = self.named(interface)? else {
            return Ok((None, Vec::new()));
        };
        let every = RouteNetlinkMessage::GetAddress(AddressMessage::default());
        let addresses = atomos_netlink::redumped(|| -> Result<_, Dumped> {
            let mut found = Vec::new();
            let answer = self
                .exchanged(&every, flags::DUMP, |message| {
                    found.extend(address_of(message, link.index));
                })
                .map_err(Dumped::Failed)?;
            Ok((found, answer))
        })
        .map_err(said_whole)?;
        Ok((Some(link), addresses))
    }

    /// The way the kernel takes to `destination`, and the link `interface`.
    fn taken(&mut self, destination: IpAddr, interface: &str) -> Asked<Taken> {
        let named = self.named(interface)?;
        let (link, gateway) = self.route(destination)?;
        Ok(Taken {
            link,
            gateway,
            named,
        })
    }

    /// The route the kernel takes to `destination`, asked for one packet
    /// (`RTM_GETROUTE`): the link it leaves by and the router it goes
    /// through, where it names them.
    fn route(&mut self, destination: IpAddr) -> Asked<(Option<Link>, Option<IpAddr>)> {
        // The one address asked for, as a host's prefix of its family.
        let host = Prefix::host(destination);
        let mut writer = Writer::new();
        writer.address(route_attribute::DESTINATION, destination);
        let asked = RouteNetlinkMessage::GetRoute(RouteMessage {
            family: address_family(host.family()),
            destination_length: host.length(),
            attributes: writer.bytes().map_err(said_whole)?.into_vec(),
            ..RouteMessage::default()
        });
        let mut way: Option<KernelRoute> = None;
        self.exchanged(&asked, flags::ACKNOWLEDGE, |message| {
            way = way.take().or_else(|| way_of(&message));
        })
        .map_err(said_whole)?;
        let (by, gateway) = way.map_or((None, None), |route| (route.link, route.gateway));
        // A route that leaves by no link -- a blackhole's -- names none.
        let link = by.map(|index| self.link(indexed(index))).transpose()?;
        Ok((link.flatten(), gateway))
    }

    /// The link of the name `interface`: none where the kernel has none.
    fn named(&mut self, interface: &str) -> Asked<Option<Link>> {
        self.link(by_name(interface)?)
    }

    /// The link `asked` names, by its index or its name: none where the
    /// kernel has no such link.
    fn link(&mut self, asked: LinkMessage) -> Asked<Option<Link>> {
        Ok(self.described(asked)?.as_ref().and_then(link_of))
    }

    /// The kernel's description of the link `asked` names, by its index or
    /// its name: none where the kernel has no such link (`ENODEV`).
    fn described(&mut self, asked: LinkMessage) -> Asked<Option<LinkMessage>> {
        let mut found = None;
        let asked = RouteNetlinkMessage::GetLink(asked);
        let heard = self.exchanged(&asked, flags::ACKNOWLEDGE, |message| {
            found = found.take().or_else(|| linked(message));
        });
        match heard {
            Ok(_) => Ok(found),
            Err(refused)
                if refused.errno() == Some(atomos_syscall_process::Errno::NODEV.raw_os_error()) =>
            {
                Ok(None)
            }
            Err(refused) => Err(said_whole(refused)),
        }
    }
}

/// What a netlink exchange could not do, said whole.
fn said_whole(error: impl std::error::Error) -> String {
    said(&error)
}

/// The kernel's refusal of a socket call, as the netlink layer says it.
fn unsent(error: atomos_syscall_process::Errno) -> atomos_netlink::Error {
    atomos_netlink::Error::refused(error.raw_os_error())
}

/// The route the kernel answered with, as `atomos-netlink` reads it: the
/// link it leaves by (`RTA_OIF`) and the router it goes through
/// (`RTA_GATEWAY`), where it names them; none where the message is no
/// route of an IP family.
fn way_of(message: &RouteNetlinkMessage) -> Option<KernelRoute> {
    let RouteNetlinkMessage::NewRoute(route) = message else {
        return None;
    };
    atomos_netlink::route::route(route)
}

/// The address an address message the kernel answered with gives the link
/// of `index`; none where it is another link's, or no message of an
/// address that is one.
fn address_of(message: RouteNetlinkMessage, index: u32) -> Option<Address> {
    let RouteNetlinkMessage::NewAddress(message) = message else {
        return None;
    };
    let address = atomos_netlink::route::address(&message).filter(|found| found.link == index)?;
    Some(Address {
        prefix: address.local.to_string(),
        four: address.local.address().is_ipv4(),
        // The scope is read from the message's header (`ifa_scope`), as
        // `atomos-netlink`'s reader of an address does not say it; an
        // address's scopes are a route's numbers (`RT_SCOPE_*`).
        global: message.scope == route_attribute::SCOPE_UNIVERSE,
    })
}

/// The link message the kernel answered with; none where it answered
/// another kind.
fn linked(message: RouteNetlinkMessage) -> Option<LinkMessage> {
    let RouteNetlinkMessage::NewLink(message) = message else {
        return None;
    };
    Some(message)
}

/// The link a link message describes, as `atomos-netlink` reads it, and
/// whether its link layer is a PPP session's, which the header alone says
/// ([`PPP`]); none for a message that names no link.
fn link_of(message: &LinkMessage) -> Option<Link> {
    let link = atomos_netlink::route::link(message)?;
    Some(Link {
        index: link.index,
        name: link.name,
        carrier: link.carrier,
        session: message.link_type == PPP,
    })
}

/// The id of the program a link message says runs natively -- by its
/// driver, `IFLA_XDP_DRV_PROG_ID` within `IFLA_XDP` -- or, where none does,
/// generically, `IFLA_XDP_SKB_PROG_ID`: the two modes the ingress loader
/// attaches in, natively where the driver lets it. The kernel gives each
/// mode's id whether its program runs alone or beside another
/// (`rtnl_xdp_fill`); an offloaded one is none of these.
///
/// # Errors
///
/// [`Malformed`] where the link's attributes or its `IFLA_XDP` cannot be
/// read, or an id is no four bytes: a program's id passed over would read
/// as no program running (decision 0121).
fn attached(message: &LinkMessage) -> Result<Option<u32>, Malformed> {
    let (mut native, mut generic) = (None, None);
    for described in attributes::read(&message.attributes)? {
        if described.kind != XDP {
            continue;
        }
        for xdp in attributes::read(described.value)? {
            match xdp.kind {
                XDP_NATIVE => native = native.or(Some(xdp.u32()?)),
                XDP_GENERIC => generic = generic.or(Some(xdp.u32()?)),
                _ => {}
            }
        }
    }
    Ok(native.or(generic))
}

/// A request for the link of the name `interface` (`IFLA_IFNAME`).
fn by_name(interface: &str) -> Asked<LinkMessage> {
    let mut writer = Writer::new();
    writer.string(link_attribute::NAME, interface);
    Ok(LinkMessage {
        attributes: writer.bytes().map_err(said_whole)?.into_vec(),
        ..LinkMessage::default()
    })
}

/// A request for the link of `index`.
fn indexed(index: u32) -> LinkMessage {
    LinkMessage {
        index,
        ..LinkMessage::default()
    }
}

/// Why a dump of the kernel's was not read: what it answered, or that it
/// changed what it dumped each time it was asked.
#[derive(Debug, thiserror::Error)]
enum Dumped {
    #[error("{}", atomos_error::said(.0))]
    Failed(atomos_netlink::Error),
    #[error("the kernel changed its addresses while each of its dumps was read")]
    Interrupted,
}

impl From<Interrupted> for Dumped {
    fn from(_: Interrupted) -> Self {
        Self::Interrupted
    }
}

#[cfg(test)]
mod tests {
    //! Each claim judged by partition of what the kernel says (the oracle:
    //! rtnetlink(7)'s flags, link types and scopes, as docs/boot/testd.md
    //! reads them), and asked of the kernel itself of the loopback, which
    //! every network namespace has: up, `127.0.0.1/8` of host scope, the
    //! local route to it.

    use std::net::{IpAddr, Ipv4Addr};

    use atomos_test_world::claim::{Addressed, LinkLayer};

    use super::{Address, Link, Taken, judged_link, judged_route};
    use crate::answer::{Answer, value};

    fn link(carrier: bool, session: bool) -> Link {
        Link {
            index: 7,
            name: "lan".to_owned(),
            carrier,
            session,
        }
    }

    fn address(prefix: &str, global: bool) -> Address {
        Address {
            prefix: prefix.to_owned(),
            four: !prefix.contains(':'),
            global,
        }
    }

    fn failed(answer: Answer) -> String {
        match answer {
            Answer::Failed(why) => why,
            other => panic!("failed, not {other:?}"),
        }
    }

    /// Verifies: archreview-r27 R27-4 (a network up is its link's carrier
    /// and its address). Technique: partition. Oracle: rtnetlink(7).
    #[test]
    fn a_link_holds_where_its_layer_and_its_addresses_are_what_the_claim_says() {
        let global = [address("192.0.2.7/24", true)];
        let held = |link, addresses: &[Address], layer: &str, wanted: &str| {
            let (Some(layer), Some(address)) = (LinkLayer::read(layer), Addressed::read(wanted))
            else {
                panic!("{layer:?} is a link's layer, {wanted:?} an address it holds");
            };
            judged_link("lan", link, addresses, layer, &address)
        };
        assert_eq!(
            held(Some(link(true, false)), &global, "carrier", "global"),
            Answer::Ok(value("192.0.2.7/24"))
        );
        assert_eq!(
            held(Some(link(false, true)), &global, "session", "global"),
            Answer::Ok(value("192.0.2.7/24"))
        );
        assert_eq!(
            held(Some(link(true, false)), &[], "carrier", "none"),
            Answer::Ok(value(""))
        );
        assert_eq!(
            held(Some(link(true, false)), &global, "carrier", "192.0.2.7/24"),
            Answer::Ok(value("192.0.2.7/24"))
        );
        for (link, addresses, layer, wanted, why) in [
            (
                None,
                &global[..],
                "carrier",
                "global",
                "the kernel has no interface lan",
            ),
            (
                Some(link(false, false)),
                &global,
                "carrier",
                "global",
                "lan has no carrier",
            ),
            (
                Some(link(true, false)),
                &global,
                "session",
                "global",
                "lan is no PPP session's link",
            ),
            (
                Some(link(true, false)),
                &[
                    address("169.254.1.1/16", false),
                    address("fe80::1/64", false),
                ],
                "carrier",
                "global",
                "lan holds 169.254.1.1/16 fe80::1/64, not an IPv4 address of global scope",
            ),
            (
                Some(link(true, false)),
                &[address("2001:db8::1/64", true)],
                "carrier",
                "global",
                "lan holds 2001:db8::1/64, not an IPv4 address of global scope",
            ),
            (
                Some(link(true, false)),
                &global,
                "carrier",
                "none",
                "lan holds 192.0.2.7/24, not no address",
            ),
            (
                Some(link(true, false)),
                &global,
                "carrier",
                "192.0.2.7/2",
                "lan holds 192.0.2.7/24, not 192.0.2.7/2",
            ),
            (
                Some(link(true, false)),
                &[],
                "carrier",
                "10.0.0.1/8",
                "lan holds no address, not 10.0.0.1/8",
            ),
        ] {
            assert_eq!(failed(held(link, addresses, layer, wanted)), why);
        }
        // A layer that is neither is no claim: the reader refuses it.
        assert!(crate::tests::read("a:b", "link-held", &["lan", "wire", "global"]).is_err());
    }

    /// Verifies: archreview-r27 R27-4 (the way out is the route the kernel
    /// takes). Technique: partition. Oracle: rtnetlink(7)'s `RTA_OIF` and
    /// `RTA_GATEWAY`.
    #[test]
    fn a_route_holds_where_the_kernel_takes_it_by_the_interface_and_through_the_router() {
        let away = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        let wan = Some(link(true, false));
        let other = Some(Link {
            index: 9,
            name: "lte".to_owned(),
            carrier: true,
            session: false,
        });
        let router = Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)));
        let taken = |link: Option<Link>, gateway, named: Option<Link>| Taken {
            link,
            gateway,
            named,
        };
        assert_eq!(
            judged_route(away, "lan", None, &taken(wan.clone(), router, wan.clone())),
            Answer::Ok(value("lan"))
        );
        assert_eq!(
            judged_route(
                away,
                "lan",
                Some("198.51.100.1"),
                &taken(wan.clone(), router, wan.clone())
            ),
            Answer::Ok(value("lan through 198.51.100.1"))
        );
        for (taken, gateway, why) in [
            (
                taken(wan.clone(), router, None),
                None,
                "the kernel has no interface lan",
            ),
            (
                taken(other, router, wan.clone()),
                None,
                "the kernel's route to 192.0.2.1 leaves by lte, not by lan",
            ),
            (
                taken(None, None, wan.clone()),
                None,
                "the kernel's route to 192.0.2.1 leaves by no interface, not by lan",
            ),
            (
                taken(wan.clone(), None, wan.clone()),
                Some("198.51.100.1"),
                "the kernel's route to 192.0.2.1 by lan goes through no router, not 198.51.100.1",
            ),
            (
                taken(wan.clone(), router, wan.clone()),
                Some("198.51.100.2"),
                "the kernel's route to 192.0.2.1 by lan goes through 198.51.100.1, not \
                 198.51.100.2",
            ),
        ] {
            assert_eq!(failed(judged_route(away, "lan", gateway, &taken)), why);
        }
    }

    /// Verifies: archreview-r36 R36-14 (the way out read from the kernel,
    /// not from `ip`'s words). Technique: partition. Oracle: rtnetlink(7):
    /// a route names its link, or names none, or the kernel refuses it.
    #[test]
    fn a_way_is_the_name_of_the_link_the_route_leaves_by_or_why_there_is_none() {
        let away = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        assert_eq!(
            super::named_way(away, Ok(Some(link(true, false)))),
            Ok("lan".to_owned())
        );
        assert_eq!(
            super::named_way(away, Ok(None)),
            Err("no route to 192.0.2.1: the kernel's route names no interface".to_owned())
        );
        assert_eq!(
            super::named_way(away, Err("Network is unreachable".to_owned())),
            Err("no route to 192.0.2.1: Network is unreachable".to_owned())
        );
    }

    /// Verifies: archreview-r27 R27-4 (the daemon asks the kernel, not
    /// iproute2). Technique: scenario. Oracle: the loopback every network
    /// namespace has, up, at `127.0.0.1/8` of host scope (rtnetlink(7)),
    /// and the kernel's local route to it.
    #[test]
    fn the_kernel_is_asked_of_the_loopback_and_answers_as_every_namespace_has_it() {
        let asked = |kind: &str, fields: &[&str]| {
            crate::answer::about(&crate::tests::claimed("a:b", kind, fields))
        };
        // Held, by every address the kernel gives the loopback.
        let Answer::Ok(held) = asked("link-held", &["lo", "carrier", "127.0.0.1/8"]) else {
            panic!("the loopback holds 127.0.0.1/8");
        };
        assert!(
            held.written().starts_with("127.0.0.1/8"),
            "{}",
            held.written()
        );
        // The loopback's IPv6 address too, where the kernel gives it one.
        let loopback = failed(asked("link-held", &["lo", "carrier", "global"]));
        assert!(
            loopback.starts_with("lo holds 127.0.0.1/8")
                && loopback.ends_with(", not an IPv4 address of global scope"),
            "{loopback}"
        );
        assert_eq!(
            failed(asked("link-held", &["lo", "session", "global"])),
            "lo is no PPP session's link"
        );
        assert_eq!(
            failed(asked("link-held", &["atomos-none0", "carrier", "none"])),
            "the kernel has no interface atomos-none0"
        );
        assert_eq!(
            asked("route-taken", &["127.0.0.1", "lo", "-"]),
            Answer::Ok(value("lo"))
        );
        assert_eq!(
            failed(asked("route-taken", &["127.0.0.1", "atomos-none0", "-"])),
            "the kernel has no interface atomos-none0"
        );
        assert_eq!(
            failed(asked("route-taken", &["127.0.0.1", "lo", "192.0.2.1"])),
            "the kernel's route to 127.0.0.1 by lo goes through no router, not 192.0.2.1"
        );
        assert_eq!(
            asked("route-taken", &["::1", "lo", "-"]),
            Answer::Ok(value("lo"))
        );
        assert_eq!(
            failed(asked("route-taken", &["nowhere", "lo", "-"])),
            "\"nowhere\" is no address"
        );
        assert_eq!(
            super::way_to(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            Ok("lo".to_owned())
        );
        // A line short of its fields, or of a kind there is none of, is no
        // claim: the reader refuses it, and nothing is asked.
        assert!(crate::tests::read("a:b", "link-held", &["lo"]).is_err());
        assert!(crate::tests::read("a:b", "route-held", &["lo", "-", "-"]).is_err());
        // A name longer than any the kernel gives a link is refused, not
        // missing: the refusal said.
        let long = failed(asked(
            "link-held",
            &["atomos-a-name-too-long", "carrier", "none"],
        ));
        assert!(
            long.starts_with("the kernel's atomos-a-name-too-long: ")
                && !long.contains("has no interface"),
            "{long}"
        );
    }

    /// The refusals no namespace of a test's makes the kernel give, each
    /// said whole as the daemon says it.
    #[test]
    fn a_refusal_and_a_dump_that_never_held_still_are_said() {
        let errno = atomos_syscall_process::Errno::NOENT;
        assert_eq!(
            super::refused("no route netlink socket")(errno),
            format!("no route netlink socket: {}", atomos_error::said(&errno))
        );
        assert_eq!(
            atomos_error::said(&super::Dumped::from(atomos_netlink::Interrupted)),
            "the kernel changed its addresses while each of its dumps was read"
        );
        assert_eq!(super::indexed(7).index, 7);
        assert_eq!(super::unsent(errno).errno(), Some(errno.raw_os_error()));
        let away = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        assert_eq!(
            super::routed(away, "wan", None, Err("unreachable".to_owned())),
            Answer::Failed("the kernel's route to 192.0.2.1: unreachable".to_owned())
        );
    }

    /// Verifies: archreview-r27 R27-4 (a route's way and a link read from
    /// the kernel's messages, not from `ip`'s words). Technique: partition
    /// of the attributes a message carries and of the messages that are
    /// none of the kind asked. Oracle: rtnetlink(7)'s `RTA_OIF`,
    /// `RTA_GATEWAY`, `IFLA_IFNAME`, `IFF_LOWER_UP` and `ARPHRD_PPP`.
    #[test]
    fn a_route_s_way_and_a_link_are_read_from_the_kernel_s_messages() {
        use atomos_netlink::attributes::Writer;
        use atomos_netlink::family;
        use atomos_netlink::route::{
            AddressMessage, LinkMessage, RouteMessage, RouteNetlinkMessage, address_attribute,
            link_attribute, link_flags, route_attribute,
        };
        let router = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1));
        let mut written = Writer::new();
        written
            .u32(route_attribute::TABLE, 254)
            .u32(route_attribute::OUTPUT_LINK, 3)
            .address(route_attribute::GATEWAY, router);
        let route = RouteMessage {
            family: family::INET,
            attributes: written.bytes().expect("written").into_vec(),
            ..RouteMessage::default()
        };
        let way = |message: &RouteNetlinkMessage| {
            super::way_of(message).map(|route| (route.link, route.gateway))
        };
        assert_eq!(
            way(&RouteNetlinkMessage::NewRoute(route)),
            Some((Some(3), Some(router)))
        );
        let mut written = Writer::new();
        written.address(
            route_attribute::GATEWAY,
            IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),
        );
        let route = RouteMessage {
            family: family::INET6,
            attributes: written.bytes().expect("written").into_vec(),
            ..RouteMessage::default()
        };
        assert_eq!(
            way(&RouteNetlinkMessage::NewRoute(route)),
            Some((None, Some(IpAddr::V6(std::net::Ipv6Addr::LOCALHOST))))
        );
        let mut written = Writer::new();
        written
            .u32(link_attribute::MTU, 1492)
            .string(link_attribute::NAME, "ppp0");
        let link = LinkMessage {
            index: 9,
            flags: link_flags::LOWER_UP,
            link_type: super::PPP,
            attributes: written.bytes().expect("written").into_vec(),
            ..LinkMessage::default()
        };
        assert_eq!(
            super::linked(RouteNetlinkMessage::NewLink(link.clone()))
                .as_ref()
                .and_then(super::link_of),
            Some(Link {
                index: 9,
                name: "ppp0".to_owned(),
                carrier: true,
                session: true,
            })
        );
        // A message that names no link is none.
        assert_eq!(super::link_of(&LinkMessage::default()), None);
        // An address is its link's alone, and only an address message's.
        let mut written = Writer::new();
        written.address(
            address_attribute::LOCAL,
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7)),
        );
        let message = AddressMessage {
            family: family::INET,
            prefix_length: 24,
            index: 9,
            // `RT_SCOPE_HOST`.
            scope: 254,
            attributes: written.bytes().expect("written").into_vec(),
            ..AddressMessage::default()
        };
        assert_eq!(
            super::address_of(RouteNetlinkMessage::NewAddress(message.clone()), 9),
            Some(address("192.0.2.7/24", false))
        );
        let global = AddressMessage {
            scope: route_attribute::SCOPE_UNIVERSE,
            ..message.clone()
        };
        assert_eq!(
            super::address_of(RouteNetlinkMessage::NewAddress(global), 9),
            Some(address("192.0.2.7/24", true))
        );
        assert_eq!(
            super::address_of(RouteNetlinkMessage::NewAddress(message), 3),
            None
        );
        assert_eq!(
            super::address_of(RouteNetlinkMessage::NewLink(link.clone()), 9),
            None
        );
        // A message of another kind is neither.
        assert_eq!(way(&RouteNetlinkMessage::NewLink(link)), None);
        assert_eq!(
            super::linked(RouteNetlinkMessage::NewRoute(RouteMessage::default())),
            None
        );
    }

    /// `IFLA_XDP_ATTACHED`, `IFLA_XDP_PROG_ID` and `IFLA_XDP_HW_PROG_ID`
    /// (`linux/if_link.h`): what the kernel writes in a link's `IFLA_XDP`
    /// beside the ids the reader takes, which it passes over.
    const ATTACHED: u16 = 2;
    const PROGRAM: u16 = 4;
    const OFFLOADED: u16 = 7;

    /// The modes `IFLA_XDP_ATTACHED` says (`XDP_ATTACHED_*`).
    const NONE: u8 = 0;
    const DRIVER: u8 = 1;
    const SOCKET_BUFFER: u8 = 2;
    const HARDWARE: u8 = 3;
    const MULTIPLE: u8 = 4;

    /// A link message of `lan` whose `IFLA_XDP` holds what `xdp` writes.
    fn with(xdp: impl FnOnce(&mut atomos_netlink::attributes::Writer)) -> super::LinkMessage {
        let mut written = atomos_netlink::attributes::Writer::new();
        written
            .string(atomos_netlink::route::link_attribute::NAME, "lan")
            .nest(super::XDP, xdp);
        super::LinkMessage {
            attributes: written.bytes().expect("written").into_vec(),
            ..super::LinkMessage::default()
        }
    }

    /// Verifies: archreview-r27 R27-4 and the review of 2026-12-24 (the
    /// program on a port read from the kernel, not from `ip`'s words).
    /// Technique: partition of the modes a program runs in. Oracle:
    /// rtnetlink's `IFLA_XDP` as `rtnl_xdp_fill` writes it: each mode's
    /// program by its own id, alone (`XDP_ATTACHED_DRV` or `_SKB`, with
    /// `IFLA_XDP_PROG_ID`) or beside an offloaded one
    /// (`XDP_ATTACHED_MULTI`).
    #[test]
    fn the_program_a_link_runs_natively_or_generically_is_read_by_its_id() {
        use super::{XDP_GENERIC, XDP_NATIVE};
        let alone = with(|xdp| {
            xdp.u32(XDP_NATIVE, 42)
                .u8(ATTACHED, DRIVER)
                .u32(PROGRAM, 42);
        });
        assert_eq!(super::attached(&alone), Ok(Some(42)));
        // Beside an offloaded one, in the order the kernel writes them:
        // native and generic never run at once (`dev_xdp_attach`).
        let beside = with(|xdp| {
            xdp.u32(XDP_NATIVE, 42)
                .u32(OFFLOADED, 9)
                .u8(ATTACHED, MULTIPLE);
        });
        assert_eq!(super::attached(&beside), Ok(Some(42)));
        let generic_beside = with(|xdp| {
            xdp.u32(XDP_GENERIC, 7)
                .u32(OFFLOADED, 9)
                .u8(ATTACHED, MULTIPLE);
        });
        assert_eq!(super::attached(&generic_beside), Ok(Some(7)));
        let generic = with(|xdp| {
            xdp.u32(XDP_GENERIC, 7)
                .u8(ATTACHED, SOCKET_BUFFER)
                .u32(PROGRAM, 7);
        });
        assert_eq!(super::attached(&generic), Ok(Some(7)));
        let offloaded = with(|xdp| {
            xdp.u32(OFFLOADED, 9).u8(ATTACHED, HARDWARE).u32(PROGRAM, 9);
        });
        assert_eq!(super::attached(&offloaded), Ok(None));
        let none = with(|xdp| {
            xdp.u8(ATTACHED, NONE);
        });
        assert_eq!(super::attached(&none), Ok(None));
        assert_eq!(super::attached(&super::LinkMessage::default()), Ok(None));
        // An id of another size than four bytes is no id: the message is
        // refused, not read as running none.
        let cut = with(|xdp| {
            xdp.put(XDP_NATIVE, &[42, 0]);
        });
        assert_eq!(
            super::attached(&cut),
            Err(atomos_netlink::attributes::Malformed)
        );
        // The loopback runs no program; a link the kernel lacks is said.
        assert_eq!(super::xdp_attached("lo"), Ok(None));
        assert_eq!(
            super::xdp_attached("atomos-none0"),
            Err("the kernel has no interface atomos-none0".to_owned())
        );
    }
}
