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
//!
//! And whether a lease on a network that is no way out answers for no more
//! than it may (`lease-aside`; Q-330, finding acts-r5-1): the address it
//! numbers the machine by lies where the network may answer for it, and an
//! address only a default route leads to -- and the router that answer goes
//! through -- leaves by the way out, by the same lookup as `routed`'s.

use std::net::IpAddr;

use atomos_interface_name::InterfaceName;
use atomos_ip_address::{Family, Prefix};
use atomos_netlink::flags::ACKNOWLEDGE;
use atomos_netlink::route::{KernelRoute, Lookup, RouteNetlinkMessage, lookup_message, route};
use atomos_netlink::{Answer as Heard, Requests};
use atomos_syscall::net::RecvFlags;
use atomos_syscall::net::netlink::{ROUTE, SocketAddrNetlink};

use crate::answer::Answer;
use crate::sockets::machine::{PART, every_address, every_link, held_whole, netlink};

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
        LEASE_ASIDE => Some(aside_answered(fields, NETWORK_MANAGER).unwrap_or_else(Answer::Failed)),
        _ => None,
    }
}

/// The kind of claim that a lease on a network that is no way out answers
/// for no more than it may (`lease-aside`; docs/boot/testd.md).
pub(crate) const LEASE_ASIDE: &str = "lease-aside";

/// A `lease-aside` claim, as its fields say it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Aside<'a> {
    /// The network the lease is on, by its link's name.
    network: &'a str,
    /// The machine's first way out, by its link's name; none where it has
    /// none.
    way_out: Option<&'a str>,
    /// An address only a default route leads to.
    away: IpAddr,
    /// The range the configuration writes for the network, where it
    /// writes one.
    range: Option<Prefix>,
    /// The machine's other networks learnt by DHCP that are no way out, by
    /// their links' names, joined by commas: the only links but its own
    /// that may answer its own subnet (G3); empty for none.
    beside: &'a str,
    /// The networks the machine serves, by their links' names, joined by
    /// commas: each a packet arrives on to be forwarded; empty for none.
    served: &'a str,
}

impl Aside<'_> {
    /// Whether `link` is one of the machine's other networks that are no
    /// way out.
    fn beside(&self, link: &str) -> bool {
        self.beside
            .split(',')
            .any(|other| !other.is_empty() && other == link)
    }

    /// The links of the networks the machine serves.
    fn served(&self) -> impl Iterator<Item = &str> {
        self.served.split(',').filter(|link| !link.is_empty())
    }
}

/// A `lease-aside` claim's six fields -- the network, the way out or `-`,
/// the address, the range or `-`, the other networks that are no way out
/// and the networks the machine serves, each joined by commas, or `-` --,
/// or why they are none.
fn aside_read<'a>(fields: &[&'a str]) -> Result<Aside<'a>, String> {
    let [network, way_out, away, range, beside, served] = fields else {
        return Err(format!(
            "a lease-aside claim names a network, its way out or -, an address, a range or -, \
             the networks beside it or - and the networks it serves or -, and has {} field(s)",
            fields.len()
        ));
    };
    Ok(Aside {
        network,
        way_out: (*way_out != "-").then_some(*way_out),
        away: away
            .parse()
            .map_err(|_| format!("a lease-aside claim's address is {away:?}"))?,
        range: optional::<Prefix>(range, "range")
            .map_err(|_| format!("a lease-aside claim's range is {range:?}"))?,
        beside: if *beside == "-" { "" } else { beside },
        served: if *served == "-" { "" } else { served },
    })
}

/// Whether the lease on the network of `aside` numbers the machine where
/// the network may answer for it, `held` being each IPv4 address the kernel
/// holds on its link with the length of the subnet the lease handed: each
/// lies in a private range (`atomos_ip_address::private_blocks`) or in the
/// written range, and that range is no wider than the subnet. The line said
/// of it where it does; else why not, naming the field to write -- a lease
/// numbered from public space whose range nobody wrote has its own subnet,
/// its server's included, answered by the way out, and a written range
/// wider than the subnet has every address of it beyond answered by the
/// network's lease (the study leasewayout's G1).
fn numbered(aside: &Aside<'_>, held: &[Prefix]) -> Result<String, String> {
    let network = aside.network;
    if held.is_empty() {
        return Err(format!(
            "{network} holds no IPv4 address: its lease is not taken"
        ));
    }
    let private = atomos_ip_address::private_blocks(Family::Ipv4);
    let mut said = Vec::with_capacity(held.len());
    for address in held {
        let (at, subnet) = (address.address(), address.network());
        if let Some(range) = aside.range
            && range.contains(at)
            && range.length() < subnet.length()
        {
            return Err(format!(
                "{range}, the networks.range written for {network}, is wider than its lease's own \
                 subnet {subnet}: every address of it beyond that subnet would be answered by \
                 {network}'s lease -- write the subnet its server numbers it from"
            ));
        }
        let within = private
            .iter()
            .copied()
            .find(|block| block.contains(at))
            .or_else(|| aside.range.filter(|range| range.contains(at)));
        let Some(within) = within else {
            let written = aside
                .range
                .map_or_else(|| "none written".to_owned(), |range| range.to_string());
            return Err(format!(
                "{network}'s lease numbers it {address}, outside the private ranges and outside \
                 its range ({written}): its own subnet, its server's address among it, would be \
                 answered by the way out -- write networks.range, the subnet its server numbers \
                 it from"
            ));
        };
        said.push(format!("{address} in {within}"));
    }
    Ok(said.join(", "))
}

/// The route the kernel's rules and tables find for `lookup`, `leaving` by
/// the link of that name, as a claim's line says it of `asked`: its link,
/// its router, its table, its prefix and its metric.
fn said_route(asked: &str, found: &KernelRoute, leaving: Option<&str>) -> String {
    format!(
        "{asked} by {} through {}, table {}'s {} at {}",
        leaving.unwrap_or("no link"),
        found
            .gateway
            .map_or_else(|| "none".to_owned(), |via| via.to_string()),
        found.table,
        found.destination,
        found.metric
    )
}

/// What the kernel answered for a lookup: the route that matched and the
/// name of the link it leaves by, or its refusal, said.
type Found<'a> = Result<(KernelRoute, Option<&'a str>), String>;

/// Whether `found`, the kernel's answer for `asked`, leaves by the link
/// `by`, which is `what` -- the way out, or the network's own: the line
/// said of it where it does; else why not, naming what answered instead --
/// its table, its prefix, its link and its router -- or the kernel's
/// refusal.
fn leaves_by(asked: IpAddr, (by, what): (&str, &str), found: &Found<'_>) -> Result<String, String> {
    match found {
        Ok((route, leaving)) => {
            let line = said_route(&asked.to_string(), route, *leaving);
            if *leaving == Some(by) {
                Ok(line)
            } else {
                Err(format!("{line}, where it is routed by {by}, {what}"))
            }
        }
        Err(why) => Err(format!(
            "{asked}: {why}, where it is routed by {by}, {what}"
        )),
    }
}

/// Whether `found`, the kernel's answer for `asked`, an address of the
/// subnet of the network of `aside`, leaves by a network that is no way
/// out: its own, or another of the machine's such networks, which the
/// claim names, whose wider private route is asked first -- which today's
/// NetworkManager path leaves standing (decision 0137's note of 2026-12-31
/// under section 6, G2 and G3, accepted until 12-netswitch) and makes no
/// way out. Answered by any other link -- a way out, its place's or not,
/// or a tunnel --, by none, or refused, it is not: [`leaves_by`]'s line
/// says why.
fn by_a_network_aside(
    asked: IpAddr,
    aside: &Aside<'_>,
    found: &Found<'_>,
) -> Result<String, String> {
    let network = aside.network;
    match found {
        Ok((route, Some(leaving))) if *leaving != network && aside.beside(leaving) => Ok(format!(
            "{}, a network that is no way out asked before {network} (G3, accepted until \
                 12-netswitch)",
            said_route(&asked.to_string(), route, Some(leaving))
        )),
        _ => leaves_by(asked, (network, "its own network"), found),
    }
}

/// [`leaves_by`] the machine's way out, `way_out`.
fn by_the_way_out(asked: IpAddr, way_out: &str, found: &Found<'_>) -> Result<String, String> {
    leaves_by(asked, (way_out, "the way out"), found)
}

/// An address of the subnet `held` is of, other than `held`'s own: its
/// first host, or the next where that is the machine's -- what the
/// network's own route is to answer, its server's among it; none of a
/// subnet of no other host.
fn neighbour(held: Prefix) -> Option<IpAddr> {
    let subnet = held.network();
    let (IpAddr::V4(own), IpAddr::V4(first), IpAddr::V4(last)) =
        (held.address(), subnet.address(), subnet.last())
    else {
        return None;
    };
    (first.to_bits().checked_add(1)?..last.to_bits())
        .find(|candidate| *candidate != own.to_bits())
        .map(|candidate| std::net::Ipv4Addr::from_bits(candidate).into())
}

/// Whether `found`, the kernel's answer for `away` on a machine with no way
/// out, is a refusal, as no route leads there: the line said of it where it
/// is; else the route that answered.
fn refused_with_no_way_out(away: IpAddr, found: &Found<'_>) -> Result<String, String> {
    match found {
        Err(why) => Ok(format!("{away}: {why}, as the machine has no way out")),
        Ok((route, leaving)) => Err(format!(
            "{}, where the machine has no way out and nothing is to route it",
            said_route(&away.to_string(), route, *leaving)
        )),
    }
}

/// `why` a neighbour's address was not answered by its network, naming
/// `networks.range` where a range is written that does not hold it -- one
/// narrower than the lease's subnet, the rest of which, its server's
/// address perhaps among it, is answered by the way out.
fn unheld(why: String, range: Option<Prefix>, neighbour: IpAddr) -> String {
    match range {
        Some(range) if !range.contains(neighbour) => format!(
            "{why} -- {range}, the networks.range written, does not hold {neighbour}: write the \
             subnet its server numbers it from"
        ),
        _ => why,
    }
}

/// A `lease-aside` claim asked of the kernel: the addresses its network's
/// link holds ([`numbered`]); then, with a way out, the lookup of its
/// address only a default route leads to, which is to leave by the way out,
/// the lookup of the router that answer goes through and of each resolver
/// the way out's lease names -- read through `program`, which asks
/// NetworkManager ([`learnt_resolvers`]) --, which are to leave by the way
/// out too; or, with none, the lookup that is to be refused.
fn aside_answered(fields: &[&str], program: &str) -> Result<Answer, String> {
    let aside = aside_read(fields)?;
    let links = every_link()?;
    let index = links
        .iter()
        .find(|link| link.name == aside.network)
        .map(|link| link.index)
        .ok_or_else(|| format!("no link {}", aside.network))?;
    let held: Vec<Prefix> = every_address()?
        .into_iter()
        .filter(|address| {
            address.link == index && !address.failed && address.local.family() == Family::Ipv4
        })
        .map(|address| address.local)
        .collect();
    aside_judged(
        &aside,
        &held,
        |destination| sent_to(destination, &links),
        |served| {
            arrived_on(served, None, &links)
                .and_then(|arriving| forwarded_to(aside.away, arriving, &links))
        },
        |way_out| learnt_resolvers(program, way_out),
    )
}

/// [`aside_answered`]'s verdict on the claim `aside`, its network's link
/// holding `held`: `found` the kernel's answer for a packet the machine
/// sends to an address, `forwarded` its answer for one to the claim's
/// address arriving on the served network of that name -- from a host of
/// it -- to be forwarded, `resolvers` the resolvers the lease of the way out
/// of that name names. Why any could not be asked, where it could not.
fn aside_judged<'a>(
    aside: &Aside<'_>,
    held: &[Prefix],
    found: impl Fn(IpAddr) -> Result<Found<'a>, String>,
    forwarded: impl Fn(&str) -> Result<Found<'a>, String>,
    resolvers: impl Fn(&str) -> Result<Vec<IpAddr>, String>,
) -> Result<Answer, String> {
    let mut said = match numbered(aside, held) {
        Ok(line) => vec![line],
        Err(why) => return Ok(Answer::Failed(why)),
    };
    // Its own subnet, its server's address among it, answered by it: what
    // a renewal's answer is routed back by (the study leasewayout's G1).
    for address in held {
        if let Some(next) = neighbour(*address) {
            match by_a_network_aside(next, aside, &found(next)?) {
                Ok(line) => said.push(line),
                Err(why) => return Ok(Answer::Failed(unheld(why, aside.range, next))),
            }
        }
    }
    let away = found(aside.away)?;
    match judged_away(aside, &away) {
        Ok(line) => said.push(line),
        Err(why) => return Ok(Answer::Failed(why)),
    }
    // The router the way out's answer goes through: the way out's own,
    // which a lease route into the way out's network would take.
    if let Some(way_out) = aside.way_out
        && let Ok((route, _)) = &away
        && let Some(router) = route.gateway
    {
        match by_the_way_out(router, way_out, &found(router)?) {
            Ok(line) => said.push(line),
            Err(why) => return Ok(Answer::Failed(why)),
        }
    }
    // Each resolver the way out's lease names: in private or shared space
    // beyond the way out's own network, only the machine's rules keep it
    // from a lease route of a network that is no way out (the residual of
    // 0137 §5's note of 2026-12-31).
    if let Some(way_out) = aside.way_out {
        for resolver in resolvers(way_out)? {
            match by_the_way_out(resolver, way_out, &found(resolver)?) {
                Ok(line) => said.push(format!("{way_out}'s resolver {line}")),
                Err(why) => {
                    return Ok(Answer::Failed(format!(
                        "{way_out}'s resolver, which its lease names: {why}"
                    )));
                }
            }
        }
    }
    // Forwarded from each network the machine serves: as its own.
    for served in aside.served() {
        match forwarded(served).and_then(|found| judged_away(aside, &found)) {
            Ok(line) => said.push(format!("forwarded from {served}: {line}")),
            Err(why) => return Ok(Answer::Failed(format!("forwarded from {served}: {why}"))),
        }
    }
    Ok(Answer::Ok(crate::answer::value(said.join("; "))))
}

/// Whether `found`, the kernel's answer for the claim's address only a
/// default route leads to, leaves by the machine's way out -- or, with
/// none, is refused: the line said of it, or why not.
fn judged_away(aside: &Aside<'_>, found: &Found<'_>) -> Result<String, String> {
    match aside.way_out {
        Some(way_out) => by_the_way_out(aside.away, way_out, found),
        None => refused_with_no_way_out(aside.away, found),
    }
}

/// The link `link` among `links`, by its index, and `source` -- or, where
/// none is given, a host of the link's subnet other than the machine: a
/// packet's source arriving on it.
fn arrived_on(
    link: &str,
    source: Option<IpAddr>,
    links: &[atomos_netlink::route::KernelLink],
) -> Result<(u32, IpAddr), String> {
    let index = links
        .iter()
        .find(|each| each.name == link)
        .map(|each| each.index)
        .ok_or_else(|| format!("no link {link} to arrive on"))?;
    let source = match source {
        Some(source) => source,
        None => source_on(link, index, every_address()?)?,
    };
    Ok((index, source))
}

/// A host of the IPv4 subnet the link `link`, of index `index`, holds an
/// address of among `addresses`, other than the machine.
fn source_on(
    link: &str,
    index: u32,
    addresses: Vec<atomos_netlink::route::KernelAddress>,
) -> Result<IpAddr, String> {
    addresses
        .into_iter()
        .filter(|address| address.link == index && address.local.family() == Family::Ipv4)
        .find_map(|address| neighbour(address.local))
        .ok_or_else(|| format!("{link} holds no IPv4 subnet to arrive from"))
}

/// What the kernel answers for a packet the machine sends to `destination`:
/// the route that matched and the name of its link among `links`, or the
/// kernel's refusal, said; why it could not be asked, where it could not.
fn sent_to(
    destination: IpAddr,
    links: &[atomos_netlink::route::KernelLink],
) -> Result<Found<'_>, String> {
    found_for(
        &Lookup {
            destination,
            arriving: None,
            mark: None,
        },
        links,
    )
}

/// [`sent_to`] for a packet to `destination` arriving on the link of
/// index `arriving.0` from `arriving.1`, to be forwarded.
fn forwarded_to(
    destination: IpAddr,
    arriving: (u32, IpAddr),
    links: &[atomos_netlink::route::KernelLink],
) -> Result<Found<'_>, String> {
    found_for(
        &Lookup {
            destination,
            arriving: Some(arriving),
            mark: None,
        },
        links,
    )
}

/// The kernel's answer for `lookup`: the route that matched and the name
/// of its link among `links`, or its refusal, said.
fn found_for<'a>(
    lookup: &Lookup,
    links: &'a [atomos_netlink::route::KernelLink],
) -> Result<Found<'a>, String> {
    Ok(kernel_answer(lookup)?
        .map(|route| {
            let leaving = route.link.and_then(|index| {
                links
                    .iter()
                    .find(|link| link.index == index)
                    .map(|link| link.name.as_str())
            });
            (route, leaving)
        })
        .map_err(|refusal| atomos_error::said(&refusal)))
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

/// A rule of the profile of a network that is no way out that its
/// breakers take away alone, the others left (`unrule`; the study
/// leasewayout's breakers (2) and (3)).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Unruled {
    /// R0 (`r0`): `main` asked first, its default passed over, which keeps
    /// a lease's route from taking the way out's own network.
    Main,
    /// The written range's (`range`), which keeps the network's own subnet
    /// answered by it where it is numbered from public space.
    Range,
}

impl Unruled {
    /// The one `word` names, if any does.
    pub(crate) fn named(word: &str) -> Option<Self> {
        match word {
            "r0" => Some(Self::Main),
            "range" => Some(Self::Range),
            _ => None,
        }
    }

    /// The word that names it.
    pub(crate) const fn word(self) -> &'static str {
        match self {
            Self::Main => "r0",
            Self::Range => "range",
        }
    }

    /// Whether `rule`, as NetworkManager says a profile's rule, is it: R0
    /// asks `main`; the range's asks for a prefix of no private block.
    fn is(self, rule: &str) -> bool {
        let words: Vec<&str> = rule.split_whitespace().collect();
        match self {
            Self::Main => words
                .windows(2)
                .any(|pair| pair == ["table", "254"] || pair == ["table", "main"]),
            Self::Range => words
                .windows(2)
                .filter(|pair| pair[0] == "to")
                .filter_map(|pair| pair[1].parse::<Prefix>().ok())
                .any(|to| {
                    !atomos_ip_address::private_blocks(Family::Ipv4)
                        .iter()
                        .any(|block| block.covers(to))
                }),
        }
    }
}

/// How long `nmcli` is given to say or do anything.
const NMCLI: std::time::Duration = std::time::Duration::from_secs(60);

/// The program NetworkManager is asked through on a running machine; a
/// test hands a stand-in in its place.
pub(crate) const NETWORK_MANAGER: &str = "nmcli";

/// The rules of a profile as `nmcli -g ipv4.routing-rules` says them, a
/// comma between two, without `unruled`: as NetworkManager is told them
/// again. Why not, where the profile holds no such rule or more than one.
fn kept_rules(said: &str, unruled: Unruled) -> Result<String, String> {
    let (taken, kept): (Vec<&str>, Vec<&str>) = said
        .split(',')
        .map(str::trim)
        .filter(|rule| !rule.is_empty())
        .partition(|rule| unruled.is(rule));
    if taken.len() != 1 {
        return Err(format!(
            "the profile's rules hold {} rule(s) {} names, and its breaker takes one: {}",
            taken.len(),
            unruled.word(),
            said.trim()
        ));
    }
    Ok(kept.join(", "))
}

/// `program`, which asks NetworkManager ([`NETWORK_MANAGER`] or a
/// stand-in), run with `arguments` within [`NMCLI`]: what it printed, or
/// why not, said as `nmcli` and its arguments.
fn nmcli(program: &str, arguments: &[&str]) -> Result<String, String> {
    let mut run = Vec::with_capacity(arguments.len() + 1);
    run.push(program);
    run.extend_from_slice(arguments);
    let ran = crate::answer::output_within(&run, NMCLI)?;
    if ran.worked {
        Ok(ran.printed)
    } else {
        Err(format!(
            "nmcli {} failed: {}",
            arguments.join(" "),
            ran.said.trim()
        ))
    }
}

/// The resolvers the lease of the way out `way_out` names (DHCP option 6),
/// as NetworkManager, asked through `program`, says its options: none where
/// it holds no lease. Why not, where it could not be asked or says one
/// that is no address.
fn learnt_resolvers(program: &str, way_out: &str) -> Result<Vec<IpAddr>, String> {
    resolvers_said(&nmcli(
        program,
        &["-t", "-f", "DHCP4", "device", "show", way_out],
    )?)
}

/// The resolvers in `said`, NetworkManager's lines of a lease's options,
/// `DHCP4.OPTION[<n>]:<name> = <value>` each: those of the option
/// `domain_name_servers`, its value addresses between spaces. Why not,
/// where one is no IPv4 address.
fn resolvers_said(said: &str) -> Result<Vec<IpAddr>, String> {
    let mut resolvers = Vec::new();
    for line in said.lines() {
        let option = line.split_once(':').map_or(line, |(_, option)| option);
        let Some((name, value)) = option.split_once(" = ") else {
            continue;
        };
        if name.trim() != "domain_name_servers" {
            continue;
        }
        for word in value.split_whitespace() {
            let resolver: std::net::Ipv4Addr = word
                .parse()
                .map_err(|_| format!("the lease's resolver {word:?} is no IPv4 address: {line}"))?;
            resolvers.push(resolver.into());
        }
    }
    Ok(resolvers)
}

/// The rule `unruled` taken away from the device of `network`, live, the
/// profile's other rules left as they are (`nmcli device modify`, which
/// NetworkManager reapplies without taking the device down), NetworkManager
/// asked through `program`: why not, where it was not.
pub(crate) fn unrule(program: &str, network: &str, unruled: Unruled) -> Result<(), String> {
    let said = nmcli(
        program,
        &["-g", "ipv4.routing-rules", "connection", "show", network],
    )?;
    let kept = kept_rules(&said, unruled)?;
    nmcli(
        program,
        &["device", "modify", network, "ipv4.routing-rules", &kept],
    )
    .map(drop)
}

/// The routes the profile of `network` adds taken away from its device,
/// live, its lease's left as they are and the profile itself untouched
/// (`nmcli device modify`), NetworkManager asked through `program`: why
/// not, where they were not.
pub(crate) fn unroute(program: &str, network: &str) -> Result<(), String> {
    nmcli(program, &["device", "modify", network, "ipv4.routes", ""]).map(drop)
}

/// The profile of `network` brought up again, every rule and route of it
/// back, NetworkManager asked through `program`: why not, where it was not.
pub(crate) fn rule(program: &str, network: &str) -> Result<(), String> {
    nmcli(program, &["connection", "up", network]).map(drop)
}

/// Where the machine's way out is asked for: an address of the internet
/// -- Quad9's, which the test's world stands for --, which only a default
/// route leads to.
const ELSEWHERE: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(9, 9, 9, 9));

/// The profiles of `network`, which is no way out, and of the way out --
/// the link a packet to [`ELSEWHERE`] leaves by now, where one does --
/// taken down, and the network's brought up before the way out's,
/// NetworkManager asked through `program`: an order the machine's start
/// does not promise, after which every rule of either is to stand as it
/// stood. Why not, where it was not.
pub(crate) fn up_first(program: &str, network: &str) -> Result<(), String> {
    let links = every_link()?;
    let way_out = sent_to(ELSEWHERE, &links)?
        .ok()
        .and_then(|(_, leaving)| leaving)
        .filter(|link| *link != network);
    for (word, profile) in order_up_first(network, way_out) {
        nmcli(program, &["connection", word, profile])?;
    }
    Ok(())
}

/// What [`up_first`] tells NetworkManager, in order: each profile down,
/// the network's up, and the way out's after it, where there is one.
fn order_up_first<'a>(network: &'a str, way_out: Option<&'a str>) -> Vec<(&'static str, &'a str)> {
    let mut order = Vec::with_capacity(4);
    order.extend(way_out.map(|way_out| ("down", way_out)));
    order.extend([("down", network), ("up", network)]);
    order.extend(way_out.map(|way_out| ("up", way_out)));
    order
}

/// What the kernel's rules and tables answer for a packet to `destination`
/// -- sent by the machine, or `arriving` on a link from a source, to be
/// forwarded: none for a host of the link's own subnet, its first that is
/// not the machine -- said on one line (`lookup`, a measurement's): `TESTD
/// looked-up`, what was asked, and the route that matched or the kernel's
/// refusal; after a tab why it could not be asked.
pub(crate) fn looked(destination: IpAddr, arriving: Option<(&str, Option<IpAddr>)>) -> String {
    let unasked = arriving.map_or_else(
        || destination.to_string(),
        |(link, source)| {
            let source = source.map_or_else(|| "a host of it".to_owned(), |at| at.to_string());
            format!("{destination} from {source} on {link}")
        },
    );
    let answer = every_link().and_then(|links| {
        let arriving = arriving
            .map(|(link, source)| {
                arrived_on(link, source, &links).map(|(index, source)| (link, index, source))
            })
            .transpose()?;
        let asked = arriving.map_or_else(
            || destination.to_string(),
            |(link, _, source)| format!("{destination} from {source} on {link}"),
        );
        let lookup = Lookup {
            destination,
            arriving: arriving.map(|(_, index, source)| (index, source)),
            mark: None,
        };
        let found = found_for(&lookup, &links)?;
        Ok(match found {
            Ok((route, leaving)) => said_route(&asked, &route, leaving),
            Err(why) => format!("{asked}: refused, {why}"),
        })
    });
    match answer {
        Ok(line) => format!("TESTD looked-up {line}"),
        Err(why) => format!("TESTD looked-up {unasked}\t{why}"),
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
    let answered = said_route(&asked_as(asked), found, leaving);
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
/// testd's line is asked (`crate::way`); its refusal said as why there is
/// none.
pub(crate) fn looked_up(lookup: &Lookup) -> Result<KernelRoute, String> {
    kernel_answer(lookup)?.map_err(|refusal| atomos_error::said(&refusal))
}

/// What the kernel answers `lookup` with, asked on a socket of this call's:
/// the route its rules and tables find, or its refusal -- `ENETUNREACH`
/// where no route leads there --; why it could not be asked, where it could
/// not.
#[expect(
    clippy::disallowed_methods,
    reason = "the test daemon asks the kernel's route family which route it finds, a netlink request (ci/raw-datagram-senders.tsv)"
)]
fn kernel_answer(lookup: &Lookup) -> Result<Result<KernelRoute, atomos_netlink::Error>, String> {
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
        let heard = answer.read(&buffer[..copied], |message: RouteNetlinkMessage| {
            found = found.take().or_else(|| routed(message));
        });
        // The kernel's refusal is its answer; an answer that cannot be read
        // is none.
        let heard = match heard {
            Err(refusal) if refusal.errno().is_some() => return Ok(Err(refusal)),
            heard => heard.map_err(|unread| atomos_error::said(&unread))?,
        };
        if heard != atomos_netlink::Heard::Continues {
            break;
        }
    }
    let found = found.ok_or_else(|| "the kernel answered no route".to_owned())?;
    Ok(Ok(found))
}

/// The route `message` carries, where it is one.
fn routed(message: RouteNetlinkMessage) -> Option<KernelRoute> {
    match message {
        RouteNetlinkMessage::NewRoute(message) => route(&message),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use atomos_ip_address::Prefix;
    use atomos_netlink::route::KernelRoute;

    use super::{
        Aside, LEASE_ASIDE, SENT_REFUSED, about, aside_read, by_the_way_out, numbered,
        refused_with_no_way_out,
    };
    use super::{Asked, judged, read, route_said};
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

    /// Verifies: REQ-NET-876. Technique: partition, boundary. Oracle: specification.
    /// Inputs: equivalence partitioning over each field's forms -- a
    /// way out and none, a range and none, malformed -- and the count.
    /// Decided by: the wire format (docs/boot/testd.md, `lease-aside`).
    #[test]
    fn a_lease_aside_claim_is_read_whole_or_refused_naming_the_field() {
        assert_eq!(
            aside_read(&["lab", "uplink", "192.0.2.1", "-", "-", "-"]),
            Ok(Aside {
                network: "lab",
                way_out: Some("uplink"),
                away: Ipv4Addr::new(192, 0, 2, 1).into(),
                range: None,
                beside: "",
                served: "",
            })
        );
        let read = aside_read(&[
            "public",
            "-",
            "192.0.2.1",
            "11.2.0.0/24",
            "lab,storage",
            "private,voice",
        ])
        .expect("read whole");
        assert_eq!(read.served().collect::<Vec<_>>(), ["private", "voice"]);
        assert_eq!(
            (read.way_out, read.range.map(|range| range.to_string())),
            (None, Some("11.2.0.0/24".to_owned()))
        );
        assert!(read.beside("lab") && read.beside("storage"));
        assert!(!read.beside("public") && !read.beside("uplink") && !read.beside(""));
        for (fields, said) in [
            (
                &["lab", "uplink", "192.0.2.1", "-", "-"][..],
                "and has 5 field(s)",
            ),
            (
                &["lab", "uplink", "away", "-", "-", "-"][..],
                "address is \"away\"",
            ),
            (
                &["lab", "uplink", "192.0.2.1", "11.2.0.0", "-", "-"][..],
                "range is \"11.2.0.0\"",
            ),
        ] {
            let why = aside_read(fields).expect_err("refused");
            assert!(why.contains(said), "{why}");
        }
    }

    /// Verifies: REQ-NET-876. Technique: decision-table. Oracle: specification.
    /// The claim fails naming `networks.range` where a lease numbers the
    /// machine outside the private ranges and outside the written range, or
    /// where that range is wider than the lease's own subnet (the study
    /// leasewayout's G1). Inputs: decision table over the address (private,
    /// public), the range (none, the subnet, wider, another) and the count of
    /// addresses. Decided by: specification, worked by hand from RFC 1918 and
    /// RFC 6598.
    #[test]
    fn a_lease_numbers_the_machine_where_the_network_may_answer_for_it() {
        let aside = |range: Option<&str>| Aside {
            network: "public",
            way_out: Some("uplink"),
            away: Ipv4Addr::new(192, 0, 2, 1).into(),
            range: range.map(|range| range.parse().expect("a range")),
            beside: "",
            served: "",
        };
        let held = |addresses: &[&str]| -> Vec<atomos_ip_address::Prefix> {
            addresses
                .iter()
                .map(|address| address.parse().expect("an address"))
                .collect()
        };
        assert_eq!(
            numbered(&aside(None), &held(&["10.101.0.10/24"])),
            Ok("10.101.0.10/24 in 10.0.0.0/8".to_owned())
        );
        assert_eq!(
            numbered(&aside(None), &held(&["100.64.3.10/24"])),
            Ok("100.64.3.10/24 in 100.64.0.0/10".to_owned())
        );
        assert_eq!(
            numbered(&aside(Some("11.2.0.0/24")), &held(&["11.2.0.10/24"])),
            Ok("11.2.0.10/24 in 11.2.0.0/24".to_owned())
        );
        // A range narrower than the subnet holds what it writes.
        assert!(numbered(&aside(Some("11.2.0.0/25")), &held(&["11.2.0.10/24"])).is_ok());
        for (range, addresses, said) in [
            (
                None,
                &["11.2.0.10/24"][..],
                "outside its range (none written)",
            ),
            (
                Some("11.3.0.0/24"),
                &["11.2.0.10/24"][..],
                "outside its range (11.3.0.0/24)",
            ),
            (
                Some("11.2.0.0/16"),
                &["11.2.0.10/24"][..],
                "11.2.0.0/16, the networks.range written for public, is wider than its lease's \
                 own subnet 11.2.0.0/24",
            ),
            (
                Some("10.0.0.0/8"),
                &["10.101.0.10/24"][..],
                "is wider than its lease's own subnet 10.101.0.0/24",
            ),
            (
                None,
                &["10.101.0.10/24", "11.2.0.10/24"][..],
                "11.2.0.10/24",
            ),
            (None, &[][..], "public holds no IPv4 address"),
        ] {
            let why = numbered(&aside(range), &held(addresses)).expect_err("refused");
            assert!(why.contains(said), "{range:?} {addresses:?}: {why}");
            assert!(
                why.contains("networks.range") || addresses.is_empty(),
                "the field to write: {why}"
            );
        }
    }

    /// Verifies: REQ-NET-873, REQ-NET-876. Technique: decision-table. Oracle: specification.
    /// With a way out, an address only a default route leads to and the router
    /// that answer goes through leave by the way out; with none, the lookup is
    /// refused (Q-330; finding acts-r5-1, the study's F1). Inputs: decision
    /// table over the way out (one, none) and the answer (the way out's route,
    /// the side network's lease's, a refusal). Decided by: specification -- the
    /// failure names the table, the prefix, the link and the router that
    /// answered, as leasewayout-proof-routes.log's lines 122 and 128 show it.
    #[test]
    fn what_only_a_default_leads_to_leaves_by_the_way_out_or_by_nothing() {
        let away: IpAddr = Ipv4Addr::new(192, 0, 2, 1).into();
        let router: IpAddr = Ipv4Addr::new(10, 100, 0, 1).into();
        let default = route(254, "0.0.0.0/0", Some("10.100.0.1"), 100);
        assert_eq!(
            by_the_way_out(away, "uplink", &Ok((default, Some("uplink")))),
            Ok("192.0.2.1 by uplink through 10.100.0.1, table 254's 0.0.0.0/0 at 100".to_owned())
        );
        // Develop's form: the lease's half of every address in `main`.
        let half = route(254, "128.0.0.0/1", Some("10.101.0.1"), 101);
        assert_eq!(
            by_the_way_out(away, "uplink", &Ok((half, Some("lab")))),
            Err(
                "192.0.2.1 by lab through 10.101.0.1, table 254's 128.0.0.0/1 at 101, where it is \
                 routed by uplink, the way out"
                    .to_owned()
            )
        );
        // R0 taken away: a piece of the way out's network from the lease's
        // table.
        let piece = route(2000, "10.100.0.0/25", Some("10.101.0.1"), 101);
        let why = by_the_way_out(router, "uplink", &Ok((piece, Some("lab")))).expect_err("F1");
        assert!(
            why.starts_with("10.100.0.1 by lab through 10.101.0.1, table 2000's 10.100.0.0/25"),
            "{why}"
        );
        let refused: super::Found<'_> = Err("Network is unreachable (os error 101)".to_owned());
        assert!(
            by_the_way_out(away, "uplink", &refused)
                .expect_err("refused")
                .contains("Network is unreachable")
        );
        assert_eq!(
            refused_with_no_way_out(away, &refused),
            Ok(
                "192.0.2.1: Network is unreachable (os error 101), as the machine has no way out"
                    .to_owned()
            )
        );
        let why = refused_with_no_way_out(away, &Ok((half, Some("lab")))).expect_err("routed");
        assert!(
            why.starts_with("192.0.2.1 by lab through 10.101.0.1, table 254's 128.0.0.0/1"),
            "{why}"
        );
    }

    /// Verifies: REQ-NET-876. Technique: scenario. Oracle: observation.
    /// Inputs: the kernel as oracle, in whatever namespace the test runs
    /// in: an address of the loopback's network leaves by `lo` through no
    /// router, by the local table's route; the loopback holds `127.0.0.1/8`,
    /// outside the private ranges, which fails the claim naming the field
    /// where no range is written; a link no namespace has fails it before
    /// the kernel is asked a route.
    #[test]
    fn the_kernel_answers_a_lease_aside_claim_of_the_loopback() {
        let links = crate::sockets::machine::every_link().expect("the links");
        let loopback: IpAddr = Ipv4Addr::new(127, 0, 0, 2).into();
        let found = super::sent_to(loopback, &links).expect("asked");
        let line = by_the_way_out(loopback, "lo", &found).expect("by lo");
        assert!(
            line.starts_with("127.0.0.2 by lo through none, table "),
            "{line}"
        );
        let Some(Answer::Failed(why)) =
            about(LEASE_ASIDE, &["lo", "lo", "127.0.0.2", "-", "-", "-"])
        else {
            panic!("no range written for a public address");
        };
        assert!(
            why.starts_with("lo's lease numbers it ") && why.contains("networks.range"),
            "{why}"
        );
        let Some(Answer::Failed(why)) =
            about(LEASE_ASIDE, &["nowhere0", "-", "192.0.2.1", "-", "-", "-"])
        else {
            panic!("no such link");
        };
        assert_eq!(why, "no link nowhere0");
        assert!(matches!(about(LEASE_ASIDE, &[]), Some(Answer::Failed(_))));
        // Its range written, the loopback's lease is judged whole: its
        // neighbour and the address by it, no router, and forwarded from
        // it -- a packet from 127.0.0.2 arriving on lo, which the kernel
        // refuses as a martian, is no packet by the way out.
        let Ok(Answer::Failed(why)) =
            super::aside_answered(&["lo", "lo", "127.0.0.2", "127.0.0.0/8", "-", "lo"], "true")
        else {
            panic!("refused as a martian");
        };
        assert!(
            why.starts_with("forwarded from lo: 127.0.0.2: ")
                && why.ends_with(", where it is routed by lo, the way out"),
            "{why}"
        );
        let said = super::looked(loopback, Some(("lo", None)));
        assert!(
            said.starts_with("TESTD looked-up 127.0.0.2 from 127.0.0.2 on lo: refused, "),
            "{said}"
        );
        let said = super::looked(loopback, Some(("lo", Some(Ipv4Addr::LOCALHOST.into()))));
        assert!(
            said.starts_with("TESTD looked-up 127.0.0.2 from 127.0.0.1 on lo: refused, "),
            "{said}"
        );
        assert_eq!(
            super::source_on("lo", u32::MAX, Vec::new()),
            Err("lo holds no IPv4 subnet to arrive from".to_owned())
        );
    }

    /// The verdict on a `lease-aside` claim of `storage` holding
    /// 10.101.0.10/24, the kernel standing in: `lookups` its answer for each
    /// address the machine sends to, `forwarded` for the claim's address
    /// arriving on each served network.
    fn judged_with(
        aside: &Aside<'_>,
        lookups: &[(&str, super::Found<'static>)],
        forwarded: &Result<super::Found<'static>, String>,
    ) -> Result<Answer, String> {
        let held: Prefix = "10.101.0.10/24".parse().expect("a prefix");
        super::aside_judged(
            aside,
            &[held],
            |destination| {
                lookups
                    .iter()
                    .find(|(at, _)| at.parse::<IpAddr>().ok() == Some(destination))
                    .map(|(_, found)| found.clone())
                    .ok_or_else(|| format!("{destination} could not be asked"))
            },
            |_| forwarded.clone(),
            |_| Ok(Vec::new()),
        )
    }

    /// Verifies: REQ-NET-875, REQ-NET-876. Technique: state transition, each
    /// lookup in turn answered by a wrong link, refused, or not asked.
    /// Oracle: specification -- the neighbour by its network, the address
    /// only a default leads to and the way out's router by the way out, and
    /// forwarded from each served network as the machine's own; with no way
    /// out, refused. Decided by: the study leasewayout's G1 and form B.
    #[test]
    fn a_lease_aside_claim_is_judged_lookup_by_lookup() {
        let aside = Aside {
            network: "storage",
            way_out: Some("uplink"),
            away: Ipv4Addr::new(192, 0, 2, 1).into(),
            range: None,
            beside: "",
            served: "lan",
        };
        let own = Ok((route(2001, "10.101.0.0/24", None, 101), Some("storage")));
        let by_default = route(254, "0.0.0.0/0", Some("10.100.0.1"), 100);
        let away = Ok((by_default, Some("uplink")));
        let router = Ok((route(254, "10.100.0.0/24", None, 100), Some("uplink")));
        let aside_by = |found: &super::Found<'static>| -> super::Found<'static> {
            found.clone().map(|(route, _)| (route, Some("storage")))
        };
        let lookups = |neighbour, away, router| {
            vec![
                ("10.101.0.1", neighbour),
                ("192.0.2.1", away),
                ("10.100.0.1", router),
            ]
        };
        let held = lookups(own.clone(), away.clone(), router.clone());
        assert_eq!(
            judged_with(&aside, &held, &Ok(away.clone())),
            Ok(Answer::Ok(crate::answer::value(
                "10.101.0.10/24 in 10.0.0.0/8; 10.101.0.1 by storage through none, table 2001's \
                 10.101.0.0/24 at 101; 192.0.2.1 by uplink through 10.100.0.1, table 254's \
                 0.0.0.0/0 at 100; 10.100.0.1 by uplink through none, table 254's 10.100.0.0/24 \
                 at 100; forwarded from lan: 192.0.2.1 by uplink through 10.100.0.1, table \
                 254's 0.0.0.0/0 at 100"
            )))
        );
        let failed = |answer: Result<Answer, String>| match answer {
            Ok(Answer::Failed(why)) => why,
            other => panic!("not failed: {other:?}"),
        };
        let why = failed(judged_with(
            &aside,
            &lookups(away.clone(), away.clone(), router.clone()),
            &Ok(away.clone()),
        ));
        assert!(why.starts_with("10.101.0.1 by uplink "), "{why}");
        let why = failed(judged_with(
            &aside,
            &lookups(own.clone(), aside_by(&away), router.clone()),
            &Ok(away.clone()),
        ));
        assert!(why.starts_with("192.0.2.1 by storage "), "{why}");
        let why = failed(judged_with(
            &aside,
            &lookups(own.clone(), away.clone(), aside_by(&router)),
            &Ok(away.clone()),
        ));
        assert!(why.starts_with("10.100.0.1 by storage "), "{why}");
        let why = failed(judged_with(&aside, &held, &Ok(aside_by(&away))));
        assert!(
            why.starts_with("forwarded from lan: 192.0.2.1 by storage "),
            "{why}"
        );
        assert_eq!(
            failed(judged_with(
                &aside,
                &held,
                &Err("no link lan to arrive on".to_owned())
            )),
            "forwarded from lan: no link lan to arrive on"
        );
        assert_eq!(
            judged_with(&aside, &held[..2], &Ok(away.clone())),
            Err("10.100.0.1 could not be asked".to_owned())
        );
    }

    /// Verifies: REQ-NET-876. Technique: partition -- a resolver the way
    /// out's lease names answered by the way out, by a network that is no
    /// way out, and one that could not be asked; none named; the lease not
    /// read. Oracle: specification -- each resolver the way out's lease
    /// names leaves by the way out (the coordinator's ruling of review 2's
    /// decision 3, 2026-12-31). Decided by: the ruling's words.
    #[test]
    fn a_resolver_the_way_out_s_lease_names_is_judged_by_the_way_out() {
        let aside = Aside {
            network: "storage",
            way_out: Some("uplink"),
            away: Ipv4Addr::new(192, 0, 2, 1).into(),
            range: None,
            beside: "",
            served: "",
        };
        let held: Prefix = "10.101.0.10/24".parse().expect("a prefix");
        let resolver: IpAddr = Ipv4Addr::new(10, 74, 210, 210).into();
        let by = |link: &'static str| -> super::Found<'static> {
            Ok((route(254, "0.0.0.0/0", Some("10.100.0.1"), 100), Some(link)))
        };
        let judged = |resolver_by: super::Found<'static>, named: Result<Vec<IpAddr>, String>| {
            super::aside_judged(
                &aside,
                &[held],
                |destination| match destination.to_string().as_str() {
                    "10.101.0.1" => Ok(Ok((
                        route(2001, "10.101.0.0/24", None, 101),
                        Some("storage"),
                    ))),
                    "10.74.210.210" => Ok(resolver_by.clone()),
                    _ => Ok(by("uplink")),
                },
                |_| panic!("no network served"),
                |way_out| {
                    assert_eq!(way_out, "uplink");
                    named.clone()
                },
            )
        };
        let before = "10.101.0.10/24 in 10.0.0.0/8; 10.101.0.1 by storage through none, table \
                      2001's 10.101.0.0/24 at 101; 192.0.2.1 by uplink through 10.100.0.1, \
                      table 254's 0.0.0.0/0 at 100; 10.100.0.1 by uplink through 10.100.0.1, \
                      table 254's 0.0.0.0/0 at 100";
        assert_eq!(
            judged(by("uplink"), Ok(vec![resolver])),
            Ok(Answer::Ok(crate::answer::value(format!(
                "{before}; uplink's resolver 10.74.210.210 by uplink through 10.100.0.1, table \
                 254's 0.0.0.0/0 at 100"
            ))))
        );
        assert_eq!(
            judged(by("uplink"), Ok(Vec::new())),
            Ok(Answer::Ok(crate::answer::value(before)))
        );
        assert_eq!(
            judged(
                Ok((
                    route(2001, "10.0.0.0/8", Some("10.101.0.1"), 101),
                    Some("storage")
                )),
                Ok(vec![resolver])
            ),
            Ok(Answer::Failed(
                "uplink's resolver, which its lease names: 10.74.210.210 by storage through \
                 10.101.0.1, table 2001's 10.0.0.0/8 at 101, where it is routed by uplink, the \
                 way out"
                    .to_owned()
            ))
        );
        assert_eq!(
            judged(by("uplink"), Err("nmcli device show failed: no".to_owned())),
            Err("nmcli device show failed: no".to_owned())
        );
    }

    /// Verifies: REQ-NET-876. Technique: partition of NetworkManager's
    /// lines of a lease's options -- none, a line that is no option, the
    /// resolvers' option among others, one requested only, two resolvers,
    /// one that is no address --
    /// and the lease read through a stand-in for `nmcli` and through one
    /// that fails. Oracle: specification -- `nmcli -t -f DHCP4 device show`
    /// says each option as `DHCP4.OPTION[<n>]:<name> = <value>`, option 6
    /// as `domain_name_servers` (NetworkManager 1.52, `nm-dhcp-options`).
    #[test]
    fn the_way_out_s_resolvers_are_read_from_its_lease_s_options() {
        assert_eq!(super::resolvers_said(""), Ok(Vec::new()));
        let options = "GENERAL.DEVICE:uplink\n\
                       DHCP4.OPTION[1]:broadcast_address = 10.100.0.255\n\
                       DHCP4.OPTION[2]:dhcp_client_identifier = 01:52:54:00:12:34:56\n\
                       DHCP4.OPTION[3]:domain_name_servers = 10.74.210.210 10.74.210.211\n\
                       DHCP4.OPTION[4]:requested_domain_name_servers = 1\n\
                       DHCP4.OPTION[5]:routers = 10.100.0.1\n";
        let two: Vec<IpAddr> = vec![
            Ipv4Addr::new(10, 74, 210, 210).into(),
            Ipv4Addr::new(10, 74, 210, 211).into(),
        ];
        assert_eq!(super::resolvers_said(options), Ok(two.clone()));
        assert_eq!(
            super::resolvers_said("DHCP4.OPTION[3]:domain_name_servers = 10.74.210.210 one\n"),
            Err(
                "the lease's resolver \"one\" is no IPv4 address: DHCP4.OPTION[3]:\
                 domain_name_servers = 10.74.210.210 one"
                    .to_owned()
            )
        );
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let (stand_in, log) = (directory.path().join("nmcli"), directory.path().join("log"));
        atomos_testkit::executable::write(
            &stand_in,
            format!(
                "#!/bin/sh\necho \"$*\" >> {log}\nprintf '%s' '{options}'\n",
                log = log.display()
            ),
            0o755,
        );
        let stand_in = stand_in.to_str().expect("a path in UTF-8");
        assert_eq!(super::learnt_resolvers(stand_in, "uplink"), Ok(two));
        assert_eq!(
            std::fs::read_to_string(&log).expect("the stand-in ran"),
            "-t -f DHCP4 device show uplink\n"
        );
        assert_eq!(
            super::learnt_resolvers("false", "uplink"),
            Err("nmcli -t -f DHCP4 device show uplink failed: ".to_owned())
        );
    }

    /// Verifies: REQ-NET-875, REQ-NET-876. Technique: partition. Oracle:
    /// specification -- with no way out, the claim's address is refused,
    /// sent and forwarded alike; a lease not taken asks nothing.
    #[test]
    fn a_lease_aside_claim_with_no_way_out_is_judged_by_refusals() {
        let alone = Aside {
            network: "storage",
            way_out: None,
            away: Ipv4Addr::new(192, 0, 2, 1).into(),
            range: None,
            beside: "",
            served: "lan",
        };
        let own = Ok((route(2001, "10.101.0.0/24", None, 101), Some("storage")));
        let away = Ok((
            route(254, "0.0.0.0/0", Some("10.100.0.1"), 100),
            Some("uplink"),
        ));
        let lookups = |neighbour, away| vec![("10.101.0.1", neighbour), ("192.0.2.1", away)];
        let held = lookups(own.clone(), away.clone());
        let failed = |answer: Result<Answer, String>| match answer {
            Ok(Answer::Failed(why)) => why,
            other => panic!("not failed: {other:?}"),
        };
        let refused: super::Found<'static> = Err("ENETUNREACH".to_owned());
        assert_eq!(
            judged_with(
                &alone,
                &lookups(own.clone(), refused.clone()),
                &Ok(refused.clone())
            ),
            Ok(Answer::Ok(crate::answer::value(
                "10.101.0.10/24 in 10.0.0.0/8; 10.101.0.1 by storage through none, table 2001's \
                 10.101.0.0/24 at 101; 192.0.2.1: ENETUNREACH, as the machine has no way out; \
                 forwarded from lan: 192.0.2.1: ENETUNREACH, as the machine has no way out"
            )))
        );
        let why = failed(judged_with(&alone, &held, &Ok(refused.clone())));
        assert!(why.starts_with("192.0.2.1 by uplink "), "{why}");
        // A host route its lease handed: no neighbour to ask.
        let host: Prefix = "10.101.0.10/32".parse().expect("a prefix");
        assert_eq!(
            super::aside_judged(
                &alone,
                &[host],
                |_| Ok(refused.clone()),
                |_| Ok(refused.clone()),
                |_| panic!("no way out, no lease of one to ask")
            ),
            Ok(Answer::Ok(crate::answer::value(
                "10.101.0.10/32 in 10.0.0.0/8; 192.0.2.1: ENETUNREACH, as the machine has no \
                 way out; forwarded from lan: 192.0.2.1: ENETUNREACH, as the machine has no way \
                 out"
            )))
        );
        // Its lease not taken: nothing asked.
        assert_eq!(
            super::aside_judged(
                &alone,
                &[],
                |_| Err("asked".to_owned()),
                |_| Err("asked".to_owned()),
                |_| Err("asked".to_owned())
            ),
            Ok(Answer::Failed(
                "storage holds no IPv4 address: its lease is not taken".to_owned()
            ))
        );
    }

    /// Technique: error guessing. Oracle: the kernel's message kinds -- a
    /// message that is no route is none, and a program run where nmcli
    /// would be says how it ended.
    #[test]
    fn what_is_no_route_is_none_and_a_failing_program_is_said() {
        use atomos_netlink::route::{RouteMessage, RouteNetlinkMessage};

        assert_eq!(
            super::routed(RouteNetlinkMessage::GetRoute(RouteMessage::default())),
            None
        );
        assert_eq!(super::nmcli("true", &[]), Ok(String::new()));
        assert_eq!(
            super::nmcli("false", &["device", "show"]),
            Err("nmcli device show failed: ".to_owned())
        );
        assert_eq!(
            super::neighbour("2001:db8::1/64".parse().expect("a prefix")),
            None
        );
    }

    /// Verifies: REQ-NET-872. Technique: partition. Oracle: specification.
    /// The network that is no way out is brought up before the way out,
    /// each taken down first; with no way out, it alone, down and up.
    #[test]
    fn a_network_aside_is_brought_up_before_the_way_out() {
        assert_eq!(
            super::order_up_first("storage", Some("uplink")),
            [
                ("down", "uplink"),
                ("down", "storage"),
                ("up", "storage"),
                ("up", "uplink")
            ]
        );
        assert_eq!(
            super::order_up_first("storage", None),
            [("down", "storage"), ("up", "storage")]
        );
    }

    /// Verifies: REQ-NET-873, REQ-NET-875. Technique: partition. Oracle: specification.
    /// The study leasewayout's breakers (2) and (3) take one rule away and
    /// leave the others as NetworkManager says them. Inputs: R0, the range's, a
    /// profile with neither and one with two. Decided by: the rules the lane's
    /// keyfile writes (atomos-network-plan's `learnt_routing`), as `nmcli -g`
    /// joins them.
    #[test]
    fn a_breaker_takes_one_rule_away_and_leaves_the_rest() {
        use super::{Unruled, kept_rules};

        let said = "priority 32506 from 0.0.0.0/0 table 254 suppress_prefixlength 0, priority \
                    32507 to 10.0.0.0/8 table 2001 suppress_prefixlength 7, priority 32508 to \
                    100.64.0.0/10 table 2001 suppress_prefixlength 9, priority 32509 to \
                    172.16.0.0/12 table 2001 suppress_prefixlength 11, priority 32510 to \
                    192.168.0.0/16 table 2001 suppress_prefixlength 15, priority 32511 to \
                    198.19.2.0/24 table 2001 suppress_prefixlength 23\n";
        let kept = kept_rules(said, Unruled::Main).expect("R0 taken");
        assert!(kept.starts_with("priority 32507 to 10.0.0.0/8"), "{kept}");
        assert_eq!(kept.matches("priority").count(), 5);
        let kept = kept_rules(said, Unruled::Range).expect("the range's taken");
        assert!(!kept.contains("198.19.2.0/24"), "{kept}");
        assert!(kept.contains("table 254"), "{kept}");
        assert_eq!(kept.matches("priority").count(), 5);
        // A profile without a range: nothing of it to take.
        let unranged = said.split(", priority 32511").next().expect("the rest");
        let why = kept_rules(unranged, Unruled::Range).expect_err("none");
        assert!(why.contains("hold 0 rule(s) range names"), "{why}");
        let twice = format!("{said}, priority 32499 table main suppress_prefixlength 0");
        let why = kept_rules(&twice, Unruled::Main).expect_err("two");
        assert!(why.contains("hold 2 rule(s) r0 names"), "{why}");
        for unruled in [Unruled::Main, Unruled::Range] {
            assert_eq!(Unruled::named(unruled.word()), Some(unruled));
        }
        assert_eq!(Unruled::named("r1"), None);
    }

    /// Verifies: REQ-NET-873. Technique: partition. Oracle: observation.
    /// Inputs: the kernel as oracle, in whatever namespace the test runs
    /// in: a lookup of the loopback's network is said by the route that
    /// matched; one arriving on a link no namespace has is said with why.
    #[test]
    fn a_lookup_is_said_by_the_route_that_matched() {
        let local: IpAddr = Ipv4Addr::new(127, 0, 0, 2).into();
        let said = super::looked(local, None);
        assert!(
            said.starts_with("TESTD looked-up 127.0.0.2 by lo through none, table "),
            "{said}"
        );
        let said = super::looked(local, Some(("nowhere0", Some(Ipv4Addr::LOCALHOST.into()))));
        assert_eq!(
            said,
            "TESTD looked-up 127.0.0.2 from 127.0.0.1 on nowhere0\tno link nowhere0 to arrive on"
        );
    }

    /// Verifies: REQ-NET-875, REQ-NET-876. Technique: boundary. Oracle: specification.
    /// A network's own subnet, its server among it, is answered by the network
    /// -- else a renewal's answer by unicast is routed away and the lease lost
    /// (the study leasewayout's G1). Inputs: values of the subnet (the first
    /// host the machine's, a /30, a /31 and a /32). Decided by: specification,
    /// by hand.
    #[test]
    fn a_network_s_own_subnet_is_asked_at_a_neighbour_s_address() {
        let neighbour = |held: &str| super::neighbour(held.parse().expect("an address"));
        let address = |text: &str| -> Option<IpAddr> { Some(text.parse().expect("an address")) };
        assert_eq!(neighbour("198.19.2.10/24"), address("198.19.2.1"));
        assert_eq!(neighbour("198.19.2.1/24"), address("198.19.2.2"));
        assert_eq!(neighbour("10.0.0.2/30"), address("10.0.0.1"));
        assert_eq!(neighbour("10.0.0.1/30"), address("10.0.0.2"));
        assert_eq!(neighbour("10.0.0.0/31"), None);
        assert_eq!(neighbour("10.0.0.1/32"), None);
        let server: IpAddr = Ipv4Addr::new(198, 19, 2, 1).into();
        let by_default = route(254, "0.0.0.0/0", Some("10.100.0.1"), 100);
        let why = super::leaves_by(
            server,
            ("public", "its own network"),
            &Ok((by_default, Some("uplink"))),
        )
        .expect_err("routed away");
        assert_eq!(
            why,
            "198.19.2.1 by uplink through 10.100.0.1, table 254's 0.0.0.0/0 at 100, where it is \
             routed by public, its own network"
        );
        // Asked at a neighbour: by the network, or by another network that
        // is no way out asked first (G3, option 33's classful 10.0.0.0/8 of
        // a network named before it); never by the way out, nor refused.
        let storage: IpAddr = Ipv4Addr::new(10, 101, 0, 1).into();
        let own = route(2001, "10.101.0.0/24", None, 101);
        let classful = route(2000, "10.0.0.0/8", Some("198.19.2.1"), 101);
        let aside = Aside {
            network: "storage",
            way_out: Some("uplink"),
            away: Ipv4Addr::new(192, 0, 2, 1).into(),
            range: None,
            beside: "public",
            served: "",
        };
        let aside = &aside;
        assert!(super::by_a_network_aside(storage, aside, &Ok((own, Some("storage")))).is_ok());
        let said = super::by_a_network_aside(storage, aside, &Ok((classful, Some("public"))))
            .expect("G3, accepted");
        assert!(
            said.ends_with("(G3, accepted until 12-netswitch)"),
            "{said}"
        );
        let by_default = route(254, "0.0.0.0/0", Some("10.100.0.1"), 100);
        // A link the claim names not -- a second way out in its place, its
        // lease's 10.0.0.0/8 asked by the place's neighbours' rule before
        // the side network's rules: the side server's renewals are lost
        // (G1), no G3.
        let placed = route(1002, "10.0.0.0/8", Some("10.200.0.1"), 200);
        for found in [
            Ok((by_default, Some("uplink"))),
            Ok((placed, Some("lte"))),
            Ok((by_default, None)),
            Err("ENETUNREACH".to_owned()),
        ] {
            assert!(
                super::by_a_network_aside(storage, aside, &found).is_err(),
                "{found:?}"
            );
        }
        // A range written narrower than the subnet is named where it does
        // not hold the neighbour; one that holds it, or none, is not.
        let narrow: Prefix = "10.101.0.128/25".parse().expect("a prefix");
        assert!(super::unheld("why".to_owned(), Some(narrow), storage).contains("networks.range"));
        let whole: Prefix = "10.101.0.0/24".parse().expect("a prefix");
        assert_eq!(super::unheld("why".to_owned(), Some(whole), storage), "why");
        assert_eq!(super::unheld("why".to_owned(), None, storage), "why");
        // With no way out alike: only the networks the claim names.
        let alone = Aside {
            way_out: None,
            ..*aside
        };
        let classful = route(2000, "10.0.0.0/8", Some("198.19.2.1"), 101);
        assert!(
            super::by_a_network_aside(storage, &alone, &Ok((classful, Some("public")))).is_ok()
        );
        assert!(super::by_a_network_aside(storage, &alone, &Ok((classful, Some("wg0")))).is_err());
    }
}
