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

use std::net::IpAddr;

use atomos_interface_name::InterfaceName;
use atomos_netlink::route::{KernelRoute, Lookup, lookup_message, route};
use atomos_netlink::{Answer as Heard, NLM_F_ACK, Requests, RouteNetlinkMessage};
use atomos_syscall::net::RecvFlags;
use atomos_syscall::net::netlink::{ROUTE, SocketAddrNetlink};

use crate::answer::Answer;
use crate::sockets::machine::{PART, every_link, held_whole, netlink};

/// The kind of claim this module answers.
pub(crate) const KIND: &str = "routed";

/// How many fields one lookup is written in.
const FIELDS: usize = 8;

/// One lookup of a `routed` claim, as its fields say it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Asked<'a> {
    /// The address the packet is for.
    destination: IpAddr,
    /// The link a forwarded packet arrives on, by name, and its source.
    arriving: Option<(&'a str, IpAddr)>,
    /// The mark it carries.
    mark: Option<u32>,
    /// The link it must leave by.
    leaves: &'a str,
    /// The router it must go through.
    via: Option<IpAddr>,
    /// The table of the route that must answer, and its metric where the
    /// claim names one.
    found: Option<(u32, Option<u32>)>,
}

/// `field`, or none where it is `-`, read by `parse`, `what` naming it in a
/// refusal.
fn optional<T: std::str::FromStr>(field: &str, what: &str) -> Result<Option<T>, String> {
    if field == "-" {
        return Ok(None);
    }
    field
        .parse()
        .map(Some)
        .map_err(|_| format!("a routed claim's {what} is {field:?}"))
}

/// A `routed` claim's lookups, each of [`FIELDS`] fields: at least one, and
/// none of a field it cannot read.
fn read<'a>(fields: &[&'a str]) -> Result<Vec<Asked<'a>>, String> {
    if fields.is_empty() || !fields.len().is_multiple_of(FIELDS) {
        return Err(format!(
            "a routed claim names one lookup or more, of {FIELDS} fields each, and has {}",
            fields.len()
        ));
    }
    fields
        .as_chunks::<FIELDS>()
        .0
        .iter()
        .map(|chunk| {
            let [destination, link, source, mark, leaves, via, table, metric] = chunk;
            let destination = destination
                .parse()
                .map_err(|_| format!("a routed claim's destination is {destination:?}"))?;
            let arriving = match (*link, optional::<IpAddr>(source, "source")?) {
                ("-", None) => None,
                (link, Some(source)) if link != "-" => Some((link, source)),
                _ => {
                    return Err(format!(
                        "a routed claim's arriving link {link:?} and source {source:?}: both or \
                         neither"
                    ));
                }
            };
            let found = match (optional(table, "table")?, optional(metric, "metric")?) {
                (None, None) => None,
                (Some(table), metric) => Some((table, metric)),
                (None, Some(_)) => {
                    return Err(format!(
                        "a routed claim's metric {metric:?} is of no table: its table is {table:?}"
                    ));
                }
            };
            Ok(Asked {
                destination,
                arriving,
                mark: optional(mark, "mark")?,
                leaves,
                via: optional(via, "router")?,
                found,
            })
        })
        .collect()
}

/// The kind of claim that what the machine sends by a link to an address is
/// refused before it leaves (`sent-refused`; docs/boot/testd.md).
pub(crate) const SENT_REFUSED: &str = "sent-refused";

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

/// The answer to a claim of this module's kinds; none for another kind.
pub(crate) fn about(kind: &str, fields: &[&str]) -> Option<Answer> {
    match kind {
        KIND => Some(answered(fields).unwrap_or_else(Answer::Failed)),
        SENT_REFUSED => Some(refused(fields).unwrap_or_else(Answer::Failed)),
        _ => None,
    }
}

/// A `sent-refused` claim, its fields the link and the address: one UDP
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
fn refused(fields: &[&str]) -> Result<Answer, String> {
    use atomos_syscall::net::{self, AddressFamily, SocketType, sockopt};
    use atomos_syscall_process::Errno;

    let [link, address] = fields else {
        return Err(format!(
            "a sent-refused claim names a link and an address, and has {} field(s)",
            fields.len()
        ));
    };
    // A name no link can have fails the claim as an address that is none
    // does, before anything is sent.
    let link = InterfaceName::read(link.as_bytes()).map_err(|error| {
        format!(
            "a sent-refused claim's link is {link:?}: {}",
            atomos_error::said(&error)
        )
    })?;
    let destination: std::net::Ipv4Addr = address
        .parse()
        .map_err(|_| format!("a sent-refused claim's address is {address:?}"))?;
    let sent = net::socket(AddressFamily::INET, SocketType::DGRAM, None).and_then(|socket| {
        sockopt::set_socket_bindtodevice(&socket, Some(&link))?;
        net::sendto(
            &socket,
            &[0],
            &std::net::SocketAddrV4::new(destination, DISCARD),
        )
    });
    match sent {
        Err(errno) if errno == Errno::PERM => Ok(Answer::Ok(crate::answer::value(format!(
            "a datagram to {destination} by {link}: refused"
        )))),
        Ok(_) => Err(format!("a datagram to {destination} by {link} was sent")),
        Err(errno) => Err(format!(
            "a datagram to {destination} by {link}: {}",
            atomos_error::said(&errno)
        )),
    }
}

/// Every lookup of the claim `fields` asked, and judged.
fn answered(fields: &[&str]) -> Result<Answer, String> {
    let asked = read(fields)?;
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
    for each in &asked {
        let lookup = Lookup {
            destination: each.destination,
            arriving: each
                .arriving
                .map(|(link, source)| index(link).map(|index| (index, source)))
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
fn asked_as(asked: &Asked<'_>) -> String {
    let from = asked.arriving.map_or_else(String::new, |(link, source)| {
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
fn judged(asked: &Asked<'_>, found: &KernelRoute, leaving: Option<&str>) -> Result<String, String> {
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
    let holds = leaving == Some(asked.leaves)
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
    let request = requests.framed(
        RouteNetlinkMessage::GetRoute(lookup_message(lookup)),
        NLM_F_ACK,
    );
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
    use std::net::{IpAddr, Ipv4Addr};

    use atomos_netlink::route::KernelRoute;

    use super::{Asked, SENT_REFUSED, about, judged, read, route_said};
    use crate::answer::Answer;

    /// The fields of one lookup.
    const SENT: [&str; 8] = ["192.168.20.1", "-", "-", "-", "ber-ham", "-", "-", "-"];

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

    /// Technique: equivalence partitioning over each field's forms -- none,
    /// written, malformed -- and the count. Oracle: the wire format.
    #[test]
    fn a_routed_claim_s_lookups_are_read_whole_or_refused_naming_the_field() {
        let source: IpAddr = Ipv4Addr::new(192, 168, 10, 254).into();
        assert_eq!(
            read(&SENT),
            Ok(vec![Asked {
                destination: Ipv4Addr::new(192, 168, 20, 1).into(),
                arriving: None,
                mark: None,
                leaves: "ber-ham",
                via: None,
                found: None,
            }])
        );
        let forwarded = [
            "192.168.20.254",
            "lan-ber",
            "192.168.10.254",
            "1002",
            "uplink",
            "198.51.100.1",
            "1002",
            "200",
        ];
        let both: Vec<&str> = SENT.iter().chain(&forwarded).copied().collect();
        let read_both = read(&both).expect("two lookups");
        assert_eq!(read_both.len(), 2);
        // A table alone: its metric the writer's.
        let tabled = ["192.168.20.1", "-", "-", "-", "ber-ham", "-", "3000", "-"];
        assert_eq!(
            read(&tabled).map(|asked| asked[0].found),
            Ok(Some((3000, None)))
        );
        assert_eq!(
            read_both[1],
            Asked {
                destination: Ipv4Addr::new(192, 168, 20, 254).into(),
                arriving: Some(("lan-ber", source)),
                mark: Some(1002),
                leaves: "uplink",
                via: Some(Ipv4Addr::new(198, 51, 100, 1).into()),
                found: Some((1002, Some(200))),
            }
        );
        for (fields, said) in [
            (&[][..], "one lookup or more, of 8 fields each, and has 0"),
            (&SENT[..7], "and has 7"),
            (
                &["nowhere", "-", "-", "-", "x", "-", "-", "-"][..],
                "destination is \"nowhere\"",
            ),
            (
                &["10.0.0.1", "lan", "-", "-", "x", "-", "-", "-"][..],
                "both or neither",
            ),
            (
                &["10.0.0.1", "-", "10.0.0.2", "-", "x", "-", "-", "-"][..],
                "both or neither",
            ),
            (
                &["10.0.0.1", "-", "-", "a mark", "x", "-", "-", "-"][..],
                "mark is \"a mark\"",
            ),
            (
                &["10.0.0.1", "-", "-", "-", "x", "-", "-", "50"][..],
                "metric \"50\" is of no table: its table is \"-\"",
            ),
            (
                &["10.0.0.1", "-", "-", "-", "x", "router", "-", "-"][..],
                "router is \"router\"",
            ),
        ] {
            let why = read(fields).expect_err("refused");
            assert!(why.contains(said), "{why}");
        }
    }

    /// Technique: decision table over the link, the router and the table and
    /// metric, each as named and otherwise. Oracle: specification (a lookup
    /// holds where every part it names holds), and the line names the route
    /// that answered.
    #[test]
    fn a_lookup_holds_where_the_route_that_answered_is_the_one_it_names() {
        let tunnel = route(3000, "192.168.20.0/24", None, 50);
        let sent = read(&SENT).expect("read")[0];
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
        let tabled = Asked {
            found: Some((3000, None)),
            ..sent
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
        let placed = Asked {
            destination: Ipv4Addr::new(192, 0, 2, 1).into(),
            arriving: Some(("lan", Ipv4Addr::new(192, 168, 10, 9).into())),
            mark: Some(1002),
            leaves: "spare",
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
        let answer = about("routed", &["127.0.0.1", "-", "-", "-", "lo", "-", "-", "-"]);
        assert!(
            matches!(answer, Some(Answer::Ok(_))),
            "the loopback leaves by lo: {answer:?}"
        );
        let Some(Answer::Failed(why)) = about(
            "routed",
            &["127.0.0.1", "-", "-", "-", "eth9", "-", "-", "-"],
        ) else {
            panic!("the loopback leaves by lo");
        };
        assert!(
            why.starts_with("127.0.0.1 by lo through none, table ")
                && why.ends_with("where it is routed by eth9"),
            "{why}"
        );
        let Some(Answer::Failed(why)) = about(
            "routed",
            &[
                "127.0.0.1",
                "nowhere0",
                "10.0.0.1",
                "-",
                "lo",
                "-",
                "-",
                "-",
            ],
        ) else {
            panic!("no such link");
        };
        assert_eq!(why, "no link nowhere0 to arrive on");
        assert!(about("wireguard-peer", &[]).is_none());
        assert!(matches!(about("routed", &[]), Some(Answer::Failed(_))));
    }

    /// Technique: the kernel as oracle, and error guessing: a datagram by
    /// the loopback to its own address is sent, which fails the claim; a
    /// link no namespace has is the kernel's refusal, said; a name no link
    /// can have, and fields that are no link and address, are refused
    /// before anything is sent.
    #[test]
    fn a_send_the_firewall_does_not_refuse_fails_the_claim() {
        let Some(Answer::Failed(why)) = about(SENT_REFUSED, &["lo", "127.0.0.1"]) else {
            panic!("the loopback's own address is reached");
        };
        assert_eq!(why, "a datagram to 127.0.0.1 by lo was sent");
        let Some(Answer::Failed(why)) = about(SENT_REFUSED, &["nowhere0", "127.0.0.1"]) else {
            panic!("no such link");
        };
        assert!(
            why.starts_with("a datagram to 127.0.0.1 by nowhere0: "),
            "{why}"
        );
        let Some(Answer::Failed(why)) = about(SENT_REFUSED, &["wan/0", "127.0.0.1"]) else {
            panic!("no link's name");
        };
        assert!(
            why.starts_with("a sent-refused claim's link is \"wan/0\": `/` at offset 3 "),
            "{why}"
        );
        for fields in [&["lo"][..], &["lo", "localhost"][..]] {
            assert!(
                matches!(about(SENT_REFUSED, fields), Some(Answer::Failed(_))),
                "{fields:?}"
            );
        }
    }
}
