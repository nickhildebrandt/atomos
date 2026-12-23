// SPDX-License-Identifier: Apache-2.0

//! What the kernel says of the machine's interfaces and of the route it
//! holds: the claim `link-held` (docs/boot/testd.md), and the XDP
//! program a link runs, which `xdp-attached` asks (`ingress`),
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

use std::os::fd::OwnedFd;

use atomos_error::said;
use atomos_netlink::flags::{ACKNOWLEDGE, DUMP};
use atomos_netlink::route::{Framing, KernelLink, RouteNetlinkMessage};
use atomos_netlink::{Heard, Interrupted, Requests};
use atomos_syscall::net::netlink::SocketAddrNetlink;
use atomos_syscall::net::{RecvFlags, Waiting};
use atomos_test_world::claim::{Addressed, LinkLayer};

use crate::answer::{Answer, value};

/// `link-held`: the link `interface` there with its link `layer` says,
/// holding the addresses `address` says, as the kernel's route netlink
/// tells it.
pub(crate) fn link_held(interface: &str, layer: LinkLayer, address: &Addressed) -> Answer {
    match asked(|kernel| kernel.held(interface)) {
        Ok((link, addresses)) => judged_link(interface, link, &addresses, layer, address),
        Err(why) => Answer::Failed(format!("the kernel's {interface}: {why}")),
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

/// Whether `link` and `addresses` are what a `link-held` claim of
/// `interface` says: its `layer`, and its `address` -- an IPv4 address of
/// global scope, none at all, or an address with its prefix; where it
/// holds, the addresses it holds.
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
        Addressed::Exactly(exactly) => addresses
            .iter()
            .any(|found| found.four && found.prefix == *exactly),
    };
    let holding = if held.is_empty() {
        format!("{interface} holds no address")
    } else {
        format!("{interface} holds {}", held.join(" "))
    };
    if holds {
        return Answer::Ok(value(holding));
    }
    let wanted = match address {
        Addressed::Global => "an IPv4 address of global scope",
        Addressed::Nothing => "no address",
        Addressed::Exactly(exactly) => exactly.as_str(),
    };
    Answer::Failed(format!("{holding}, not {wanted}"))
}

/// The id of the XDP program the kernel runs on `interface`, natively or
/// generically -- what `ip -details link show` says after `prog/xdp id` or
/// `prog/xdpgeneric id`: none where it runs none so.
///
/// # Errors
///
/// Why the kernel did not say, or that it has no such interface.
pub(crate) fn xdp_attached(interface: &str) -> Result<Option<u32>, String> {
    let described = asked(|kernel| kernel.described(&link_named(interface)?))?;
    described
        .map(|link| link.xdp)
        .ok_or_else(|| format!("the kernel has no interface {interface}"))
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
        reason = "the test daemon asks the kernel's route family for a link and its addresses, a netlink request (ci/raw-datagram-senders.tsv)"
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
        let addresses = atomos_netlink::redumped(|| -> Result<_, Dumped> {
            let mut found = Vec::new();
            let answer = self
                .exchanged(&atomos_netlink::route::every_address(), DUMP, |message| {
                    found.extend(address_of(&message, link.index));
                })
                .map_err(Dumped::Failed)?;
            Ok((found, answer))
        })
        .map_err(said_whole)?;
        Ok((Some(link), addresses))
    }

    /// The link of the name `interface`: none where the kernel has none.
    fn named(&mut self, interface: &str) -> Asked<Option<Link>> {
        self.link(&link_named(interface)?)
    }

    /// The link `asked` names, by its index or its name: none where the
    /// kernel has no such link.
    fn link(&mut self, asked: &RouteNetlinkMessage) -> Asked<Option<Link>> {
        Ok(self.described(asked)?.as_ref().map(link_of))
    }

    /// The kernel's link `asked` names, by its index or its name, as the
    /// netlink layer reads it: none where the kernel has no such link
    /// (`ENODEV`).
    fn described(&mut self, asked: &RouteNetlinkMessage) -> Asked<Option<KernelLink>> {
        let mut found = None;
        let heard = self.exchanged(asked, ACKNOWLEDGE, |message| {
            found = found
                .take()
                .or_else(|| atomos_netlink::route::link_in(&message));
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

/// The request for the link of the name `interface`, or why it could not
/// be written.
fn link_named(interface: &str) -> Asked<RouteNetlinkMessage> {
    atomos_netlink::route::link_named(interface).map_err(said_whole)
}

/// What a netlink exchange could not do, said whole.
fn said_whole(error: impl std::error::Error) -> String {
    said(&error)
}

/// The kernel's refusal of a socket call, as the netlink layer says it.
fn unsent(error: atomos_syscall_process::Errno) -> atomos_netlink::Error {
    atomos_netlink::Error::refused(error.raw_os_error())
}

/// The address an address message the kernel answered with gives the link
/// of `index`, as the netlink layer reads it; none where it is another
/// link's, or no message of an address that is one.
fn address_of(message: &RouteNetlinkMessage, index: u32) -> Option<Address> {
    let RouteNetlinkMessage::NewAddress(message) = message else {
        return None;
    };
    let address = atomos_netlink::route::address(message).filter(|found| found.link == index)?;
    Some(Address {
        prefix: address.local.to_string(),
        four: address.local.address().is_ipv4(),
        global: address.global,
    })
}

/// The link the netlink layer read, as a claim judges it.
fn link_of(link: &KernelLink) -> Link {
    Link {
        index: link.index,
        name: link.name.clone(),
        carrier: link.carrier,
        session: link.framing == Framing::Ppp,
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

    use atomos_test_world::claim::{Addressed, LinkLayer};

    use super::{Address, Link, judged_link, link_held};
    use crate::answer::Answer;

    /// Whether `answer` is a pass.
    fn ok(answer: &Answer) -> bool {
        matches!(answer, Answer::Ok(_))
    }

    fn exactly(address: &str) -> Addressed {
        Addressed::Exactly(address.to_owned())
    }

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
        let held = |link, addresses: &[Address], layer, wanted: Addressed| {
            judged_link("lan", link, addresses, layer, &wanted)
        };
        let carrier = LinkLayer::Carrier;
        let session = LinkLayer::Session;
        assert!(ok(&held(
            Some(link(true, false)),
            &global,
            carrier,
            Addressed::Global
        )));
        assert!(ok(&held(
            Some(link(false, true)),
            &global,
            session,
            Addressed::Global
        )));
        assert!(ok(&held(
            Some(link(true, false)),
            &[],
            carrier,
            Addressed::Nothing
        )));
        assert!(ok(&held(
            Some(link(true, false)),
            &global,
            carrier,
            exactly("192.0.2.7/24")
        )));
        for (link, addresses, layer, wanted, why) in [
            (
                None,
                &global[..],
                carrier,
                Addressed::Global,
                "the kernel has no interface lan",
            ),
            (
                Some(link(false, false)),
                &global,
                carrier,
                Addressed::Global,
                "lan has no carrier",
            ),
            (
                Some(link(true, false)),
                &global,
                session,
                Addressed::Global,
                "lan is no PPP session's link",
            ),
            (
                Some(link(true, false)),
                &[
                    address("169.254.1.1/16", false),
                    address("fe80::1/64", false),
                ],
                carrier,
                Addressed::Global,
                "lan holds 169.254.1.1/16 fe80::1/64, not an IPv4 address of global scope",
            ),
            (
                Some(link(true, false)),
                &[address("2001:db8::1/64", true)],
                carrier,
                Addressed::Global,
                "lan holds 2001:db8::1/64, not an IPv4 address of global scope",
            ),
            (
                Some(link(true, false)),
                &global,
                carrier,
                Addressed::Nothing,
                "lan holds 192.0.2.7/24, not no address",
            ),
            (
                Some(link(true, false)),
                &global,
                carrier,
                exactly("192.0.2.7/2"),
                "lan holds 192.0.2.7/24, not 192.0.2.7/2",
            ),
            (
                Some(link(true, false)),
                &[],
                carrier,
                exactly("10.0.0.1/8"),
                "lan holds no address, not 10.0.0.1/8",
            ),
        ] {
            assert_eq!(failed(held(link, addresses, layer, wanted)), why);
        }
    }

    /// Verifies: archreview-r27 R27-4 (the daemon asks the kernel, not
    /// iproute2). Technique: scenario. Oracle: the loopback every network
    /// namespace has, up, at `127.0.0.1/8` of host scope (rtnetlink(7)),
    /// and the kernel's local route to it.
    #[test]
    fn the_kernel_is_asked_of_the_loopback_and_answers_as_every_namespace_has_it() {
        let carrier = LinkLayer::Carrier;
        assert!(ok(&link_held("lo", carrier, &exactly("127.0.0.1/8"))));
        // The loopback's IPv6 address too, where the kernel gives it one.
        let loopback = failed(link_held("lo", carrier, &Addressed::Global));
        assert!(
            loopback.starts_with("lo holds 127.0.0.1/8")
                && loopback.ends_with(", not an IPv4 address of global scope"),
            "{loopback}"
        );
        assert_eq!(
            failed(link_held("lo", LinkLayer::Session, &Addressed::Global)),
            "lo is no PPP session's link"
        );
        assert_eq!(
            failed(link_held("atomos-none0", carrier, &Addressed::Nothing)),
            "the kernel has no interface atomos-none0"
        );
        // The loopback runs no XDP program; a link the kernel lacks is said.
        assert_eq!(super::xdp_attached("lo"), Ok(None));
        assert_eq!(
            super::xdp_attached("atomos-none0"),
            Err("the kernel has no interface atomos-none0".to_owned())
        );
        // A name longer than any the kernel gives a link is refused, not
        // missing: the refusal said.
        let long = failed(link_held(
            "atomos-a-name-too-long",
            carrier,
            &Addressed::Nothing,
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
        assert_eq!(
            super::unsent(errno).to_string(),
            atomos_netlink::Error::refused(errno.raw_os_error()).to_string()
        );
    }
}
