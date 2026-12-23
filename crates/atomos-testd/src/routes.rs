// SPDX-License-Identifier: Apache-2.0

//! Where the kernel routes a packet (`routed`; docs/boot/testd.md): each
//! lookup a claim names asked of the kernel's rules and tables as the packet
//! itself would be -- sent by the machine, or arriving on a link from a
//! client to be forwarded, with the mark the firewall gave it -- through the
//! one codec (`atomos_netlink::route::lookup_message`), answered by the route
//! that matched (`RTM_F_FIB_MATCH`), never by `ip`'s reading of it.
//!
//! A lookup holds where the route that answers leaves by the link the claim
//! names, through the router it names where it names one, and is the route
//! of the table and the metric it names where it names them. Every field of
//! a claim is read before the kernel is asked anything, and every lookup of
//! it must hold: the first that does not is what the claim fails by,
//! naming the route that answered instead -- its table, its prefix, its
//! link -- or the kernel's refusal.
//!
//! And whether what the machine sends by a link is refused before it leaves
//! (`sent-refused`): the firewall's drop in `output`, which the kernel says
//! to the sender as `EPERM`.

use std::net::Ipv4Addr;

use atomos_netlink::flags::ACKNOWLEDGE;
use atomos_netlink::route::{KernelRoute, Lookup, RouteNetlinkMessage, lookup_message, route};
use atomos_netlink::{Answer as Heard, Requests};
use atomos_syscall::net::RecvFlags;
use atomos_syscall::net::netlink::{ROUTE, SocketAddrNetlink};
use atomos_test_world::claim::RouteAsked;

use crate::answer::Answer;
use crate::sockets::machine::{PART, every_link, held_whole, netlink};

/// The port a refused datagram is sent to: discard's (RFC 863), which
/// nothing answers should one leave after all.
const DISCARD: u16 = 9;

/// The word that asks for every route the kernel holds (`routes`;
/// docs/boot/testd.md).
pub(crate) const ROUTES: &str = "routes";

/// Every IPv4 route the kernel holds that forwards -- a unicast route, of
/// every table --, said on one line: `TESTD routes`, a tab, and each route
/// as [`route_said`] says it, after `; ` the next; or `TESTD routes failed`,
/// a tab, and why they could not be read.
pub(crate) fn told() -> String {
    let read =
        crate::sockets::machine::every_route().and_then(|routes| Ok((routes, every_link()?)));
    match read {
        Ok((routes, links)) => {
            let said: Vec<String> = routes
                .iter()
                .filter(|route| route.kind == atomos_netlink::route::UNICAST)
                .map(|route| {
                    let name = route.link.and_then(|index| {
                        links
                            .iter()
                            .find(|link| link.index == index)
                            .map(|link| link.name.as_str())
                    });
                    route_said(route, name)
                })
                .collect();
            format!("TESTD {ROUTES}\t{}", said.join("; "))
        }
        Err(why) => format!("TESTD {ROUTES} failed\t{why}"),
    }
}

/// One route as `routes` says it: its destination, then `table`, `dev`,
/// `via`, `proto` and `metric`, each with its value -- `-` for a link or a
/// router it has none of.
fn route_said(route: &KernelRoute, link: Option<&str>) -> String {
    format!(
        "{} table {} dev {} via {} proto {} metric {}",
        route.destination,
        route.table,
        link.unwrap_or("-"),
        route
            .gateway
            .map_or_else(|| "-".to_owned(), |via| via.to_string()),
        route.protocol,
        route.metric
    )
}

/// A `sent-refused` claim, of the link and the address: one UDP
/// datagram sent to the address's discard port from a socket bound to the
/// link (`SO_BINDTODEVICE`), so that it leaves by that link whatever the
/// routes say, holds where the kernel refuses the send as the firewall's
/// drop in `output` makes it refuse (`EPERM`). A datagram sent fails the
/// claim, as does any other refusal, said with the kernel's words. A
/// program such as `ping` is no witness of it: Debian's `ping` says
/// nothing of a send the firewall refused and waits out its answer as if
/// it were lost (measured on a booted machine, 2026-12-30).
#[expect(
    clippy::disallowed_methods,
    reason = "the test daemon sends a datagram out of a link the firewall refuses, the refusal its claim judges (ci/raw-datagram-senders.tsv)"
)]
pub(crate) fn sent_refused(link: &str, destination: Ipv4Addr) -> Answer {
    use atomos_syscall::net::{self, AddressFamily, SocketType, sockopt};
    use atomos_syscall_process::Errno;

    let sent = net::socket(AddressFamily::INET, SocketType::DGRAM, None).and_then(|socket| {
        sockopt::set_socket_bindtodevice(&socket, Some(link))?;
        net::sendto(
            &socket,
            &[0],
            &std::net::SocketAddrV4::new(destination, DISCARD),
        )
    });
    match sent {
        Err(errno) if errno == Errno::PERM => Answer::Ok(crate::answer::value(format!(
            "a datagram to {destination} by {link}: refused"
        ))),
        Ok(_) => Answer::Failed(format!("a datagram to {destination} by {link} was sent")),
        Err(errno) => Answer::Failed(format!(
            "a datagram to {destination} by {link}: {}",
            atomos_error::said(&errno)
        )),
    }
}

/// A `routed` claim: each of its lookups, `asked`, asked of the kernel and
/// judged; the first that does not hold is what it fails by.
pub(crate) fn routed(asked: &[RouteAsked]) -> Answer {
    answered(asked).unwrap_or_else(Answer::Failed)
}

/// Every lookup of `asked` asked, and judged.
fn answered(asked: &[RouteAsked]) -> Result<Answer, String> {
    let links = every_link()?;
    let index = |name: &str| {
        links
            .iter()
            .find(|link| link.name == name)
            .map(|link| link.index)
            .ok_or_else(|| format!("no link {name} to arrive on"))
    };
    let name = |index: Option<u32>| {
        index.and_then(|index| {
            links
                .iter()
                .find(|link| link.index == index)
                .map(|link| link.name.as_str())
        })
    };
    let mut said = Vec::new();
    for each in asked {
        let lookup = Lookup {
            destination: each.destination,
            arriving: each
                .arriving
                .as_ref()
                .map(|(link, source)| index(link).map(|index| (index, *source)))
                .transpose()?,
            mark: each.mark,
        };
        let found = match looked_up(&lookup) {
            Ok(found) => found,
            Err(why) => return Ok(Answer::Failed(format!("{}: {why}", asked_as(each)))),
        };
        match judged(each, &found, name(found.link)) {
            Ok(line) => said.push(line),
            Err(why) => return Ok(Answer::Failed(why)),
        }
    }
    Ok(Answer::Ok(crate::answer::value(said.join("; "))))
}

/// `asked` as a claim's failure names it.
fn asked_as(asked: &RouteAsked) -> String {
    let from = asked
        .arriving
        .as_ref()
        .map_or_else(String::new, |(link, source)| {
            format!(" from {source} on {link}")
        });
    let marked = asked
        .mark
        .map_or_else(String::new, |mark| format!(" marked {mark}"));
    format!("{}{from}{marked}", asked.destination)
}

/// Whether `found`, the route that answered `asked`, leaving by the link
/// `leaving`, is the one the claim names: the line said of it where it is,
/// else why not.
fn judged(
    asked: &RouteAsked,
    found: &KernelRoute,
    leaving: Option<&str>,
) -> Result<String, String> {
    let answered = format!(
        "{} by {} through {}, table {}'s {} at {}",
        asked_as(asked),
        leaving.unwrap_or("no link"),
        found
            .gateway
            .map_or_else(|| "none".to_owned(), |via| via.to_string()),
        found.table,
        found.destination,
        found.metric
    );
    let holds = leaving == Some(asked.leaves.as_str())
        && asked.via.is_none_or(|via| found.gateway == Some(via))
        && asked.found.is_none_or(|(table, metric)| {
            found.table == table && metric.is_none_or(|metric| found.metric == metric)
        });
    if holds {
        return Ok(answered);
    }
    let through = asked
        .via
        .map_or_else(String::new, |via| format!(" through {via}"));
    let route = asked
        .found
        .map_or_else(String::new, |(table, metric)| match metric {
            Some(metric) => format!(", table {table}'s route at {metric}"),
            None => format!(", table {table}'s route"),
        });
    Err(format!(
        "{answered}, where it is routed by {}{through}{route}",
        asked.leaves
    ))
}

/// The route the kernel's rules and tables find for `lookup`, asked on a
/// socket of this call's: a `routed` claim's lookups, and the way out
/// testd's line is asked (`crate::way`).
#[expect(
    clippy::disallowed_methods,
    reason = "the test daemon asks the kernel's route family which route it finds, a netlink request (ci/raw-datagram-senders.tsv)"
)]
pub(crate) fn looked_up(lookup: &Lookup) -> Result<KernelRoute, String> {
    let socket = netlink(ROUTE).map_err(|error| atomos_error::said(&error))?;
    let mut requests = Requests::default();
    let asked = lookup_message(lookup).map_err(|error| atomos_error::said(&error))?;
    let request = requests.framed(&RouteNetlinkMessage::GetRoute(asked), ACKNOWLEDGE);
    atomos_syscall::net::sendto(&socket, request.bytes(), &SocketAddrNetlink::new(0, 0))
        .map_err(|error| atomos_error::said(&error))?;
    let mut answer: Heard = request.answer();
    let mut buffer = vec![0u8; PART];
    let mut found = None;
    loop {
        let (copied, whole) = atomos_syscall::net::recv(&socket, &mut buffer, RecvFlags::TRUNC)
            .map_err(|error| atomos_error::said(&error))?;
        let copied = held_whole(copied, whole).map_err(|error| atomos_error::said(&error))?;
        let heard = answer
            .read(&buffer[..copied], |message: RouteNetlinkMessage| {
                if let RouteNetlinkMessage::NewRoute(message) = message {
                    found = found.or_else(|| route(&message));
                }
            })
            .map_err(|error| atomos_error::said(&error))?;
        if heard != atomos_netlink::Heard::Continues {
            break;
        }
    }
    found.ok_or_else(|| "the kernel answered no route".to_owned())
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use atomos_netlink::route::KernelRoute;
    use atomos_test_world::claim::RouteAsked;

    use super::{judged, route_said, routed, sent_refused};
    use crate::answer::Answer;

    /// A lookup the machine sends of `destination`, which must leave by
    /// `leaves`, naming nothing more.
    fn sent(destination: Ipv4Addr, leaves: &str) -> RouteAsked {
        RouteAsked {
            destination: destination.into(),
            arriving: None,
            mark: None,
            leaves: leaves.to_owned(),
            via: None,
            found: None,
        }
    }

    fn route(table: u32, destination: &str, gateway: Option<&str>, metric: u32) -> KernelRoute {
        KernelRoute {
            table,
            destination: destination.parse().expect("a prefix"),
            gateway: gateway.map(|gateway| gateway.parse().expect("an address")),
            link: Some(7),
            metric,
            protocol: 3,
            kind: 1,
            congestion: None,
        }
    }

    /// Technique: decision table over the link, the router and the table and
    /// metric, each as named and otherwise. Oracle: specification (a lookup
    /// holds where every part it names holds), and the line names the route
    /// that answered.
    #[test]
    fn a_lookup_holds_where_the_route_that_answered_is_the_one_it_names() {
        let tunnel = route(3000, "192.168.20.0/24", None, 50);
        let sent = sent(Ipv4Addr::new(192, 168, 20, 1), "ber-ham");
        assert_eq!(
            judged(&sent, &tunnel, Some("ber-ham")),
            Ok(
                "192.168.20.1 by ber-ham through none, table 3000's 192.168.20.0/24 at 50"
                    .to_owned()
            )
        );
        // A lease's half of the prefix, in main, by the way out: refused,
        // naming it.
        let lease = route(254, "192.168.20.0/25", Some("198.18.0.1"), 100);
        assert_eq!(
            judged(&sent, &lease, Some("uplink-ber")),
            Err(
                "192.168.20.1 by uplink-ber through 198.18.0.1, table 254's 192.168.20.0/25 at \
                 100, where it is routed by ber-ham"
                    .to_owned()
            )
        );
        assert!(judged(&sent, &tunnel, None).is_err(), "no link");
        // Of the tunnel's table, at whatever metric its writer gave it: its
        // route in `main` instead, as develop wrote it, is refused.
        let tabled = RouteAsked {
            found: Some((3000, None)),
            ..sent.clone()
        };
        assert!(judged(&tabled, &tunnel, Some("ber-ham")).is_ok());
        let flattened = route(254, "192.168.20.0/24", None, 50);
        assert_eq!(
            judged(&tabled, &flattened, Some("ber-ham")),
            Err(
                "192.168.20.1 by ber-ham through none, table 254's 192.168.20.0/24 at 50, where \
                 it is routed by ber-ham, table 3000's route"
                    .to_owned()
            )
        );
        let placed = RouteAsked {
            destination: Ipv4Addr::new(192, 0, 2, 1).into(),
            arriving: Some(("lan".to_owned(), Ipv4Addr::new(192, 168, 10, 9).into())),
            mark: Some(1002),
            leaves: "spare".to_owned(),
            via: Some(Ipv4Addr::new(198, 51, 100, 1).into()),
            found: Some((1002, Some(200))),
        };
        let default = route(1002, "0.0.0.0/0", Some("198.51.100.1"), 200);
        assert!(judged(&placed, &default, Some("spare")).is_ok());
        for (other, said) in [
            (
                route(1002, "0.0.0.0/0", Some("198.51.100.2"), 200),
                "through 198.51.100.1",
            ),
            (
                route(1003, "0.0.0.0/0", Some("198.51.100.1"), 300),
                "table 1002's route at 200",
            ),
        ] {
            let why = judged(&placed, &other, Some("spare")).expect_err("refused");
            assert!(
                why.starts_with("192.0.2.1 from 192.168.10.9 on lan marked 1002 by spare")
                    && why.contains(said),
                "{why}"
            );
        }
    }

    /// Technique: partition -- a route through a router on a link, and one
    /// of neither. Oracle: docs/boot/testd.md, `routes`.
    #[test]
    fn a_route_is_said_by_each_of_its_parts_and_a_dash_for_what_it_has_none_of() {
        let leased = route(254, "192.168.39.0/25", Some("198.18.0.1"), 100);
        assert_eq!(
            route_said(&leased, Some("uplink-ber")),
            "192.168.39.0/25 table 254 dev uplink-ber via 198.18.0.1 proto 3 metric 100"
        );
        let tunnel = route(3000, "192.168.39.0/24", None, 50);
        assert_eq!(
            route_said(&tunnel, None),
            "192.168.39.0/24 table 3000 dev - via - proto 3 metric 50"
        );
    }

    /// Technique: the kernel as oracle: what `routes` says is the line its
    /// readers take apart -- every route after the word and a tab, or why
    /// none could be read.
    #[test]
    fn every_route_is_said_on_one_line_after_its_word() {
        let said = super::told();
        assert!(
            said.starts_with("TESTD routes\t") || said.starts_with("TESTD routes failed\t"),
            "{said}"
        );
        assert!(!said.contains('\n'), "{said}");
    }

    /// Technique: the kernel as oracle, in the test's own namespace: the
    /// loopback's address leaves by `lo` -- by the local table's route,
    /// which the kernel keeps merged into `main` and says of it where no
    /// rule of the namespace is its own -- and a link no namespace has is
    /// refused before the kernel is asked.
    #[test]
    fn the_kernel_answers_a_lookup_by_the_route_that_matched() {
        let answer = routed(&[sent(Ipv4Addr::LOCALHOST, "lo")]);
        assert!(
            matches!(answer, Answer::Ok(_)),
            "the loopback leaves by lo: {answer:?}"
        );
        let Answer::Failed(why) = routed(&[sent(Ipv4Addr::LOCALHOST, "eth9")]) else {
            panic!("the loopback leaves by lo");
        };
        assert!(
            why.starts_with("127.0.0.1 by lo through none, table ")
                && why.ends_with("where it is routed by eth9"),
            "{why}"
        );
        let Answer::Failed(why) = routed(&[RouteAsked {
            arriving: Some(("nowhere0".to_owned(), Ipv4Addr::new(10, 0, 0, 1).into())),
            ..sent(Ipv4Addr::LOCALHOST, "lo")
        }]) else {
            panic!("no such link");
        };
        assert_eq!(why, "no link nowhere0 to arrive on");
    }

    /// Technique: the kernel as oracle, and error guessing: a datagram by
    /// the loopback to its own address is sent, which fails the claim; a
    /// link no namespace has is the kernel's refusal, said.
    #[test]
    fn a_send_the_firewall_does_not_refuse_fails_the_claim() {
        let Answer::Failed(why) = sent_refused("lo", Ipv4Addr::LOCALHOST) else {
            panic!("the loopback's own address is reached");
        };
        assert_eq!(why, "a datagram to 127.0.0.1 by lo was sent");
        let Answer::Failed(why) = sent_refused("nowhere0", Ipv4Addr::LOCALHOST) else {
            panic!("no such link");
        };
        assert!(
            why.starts_with("a datagram to 127.0.0.1 by nowhere0: "),
            "{why}"
        );
    }
}
