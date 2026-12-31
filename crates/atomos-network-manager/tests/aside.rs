// SPDX-License-Identifier: Apache-2.0

//! What the kernel answers for a DHCP lease on a network that is no way out
//! (Q-330; finding acts-r5-1, the study leasewayout), shown in namespaces of
//! the test's own, never assumed: routes and rules written by the
//! reconciler's own writer, every question asked through
//! `atomos_netlink::route::lookup_message` as the claims ask it.
//!
//! The machine: a way out `up0`, its lease `192.168.1.50/24` through
//! `192.168.1.1`, and a side network `side0` that is no way out, its lease
//! `172.20.0.50/24` through `172.20.0.1` -- or numbered from public space,
//! `192.0.2.50/24` through `192.0.2.1`, its written range `192.0.2.0/24`.
//! Each machine in one of three forms ([`Routing`]):
//!
//! - **the profile's** (NetworkManager's path, the study's form B): every
//!   route the lease names but its default (`never-default`), and the link's
//!   own prefix, in the side network's table, asked by the rules
//!   `atomos_network_plan::learnt_routing` gives -- R0, one for each private
//!   block, one for the range; the way out's default and network in `main`;
//! - **the own engine's**: the routes `atomos_dhcp`'s policy keeps, laid as
//!   `atomos_network_manager::intended::intended` asks -- each learnt
//!   network's table asked whole after `main`, the one way out's after every
//!   network that is no way out --, the kernel's own prefix route of each
//!   lease's address in `main`;
//! - **develop's**: every route the lease names in `main` beside the way
//!   out's default, `never-default` alone.
//!
//! **The namespaces.** A test runs as root of a user and network namespace
//! of its own (`common::namespaced`), where its first form is built; its
//! thread then takes a network namespace of its own (`unshare(2)`,
//! `CLONE_NEWNET`, which root of the user namespace may) for the next form.
//! A netlink socket keeps to the namespace it was made in, so each form's
//! writer and asking socket go on asking that form after the thread has
//! left it: one test asks two forms side by side, never one namespace
//! flushed and loaded again. `ip`, which the setup and the rules with a
//! destination take, works in the namespace the thread is in, so each form
//! is whole before the thread leaves it.
//!
//! **The policy.** What the own engine keeps of a lease is
//! `atomos_dhcp`'s policy's own answer, never a copy of its rules: the
//! server's acknowledgement written in the codec's options and read by
//! `atomos_dhcp::lease::Lease::of` on a link that is no way out
//! ([`kept_as_carried`]).

mod common;

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};
use std::os::fd::OwnedFd;
use std::time::{Duration, Instant};

use atomos_dhcp::Randomness;
use atomos_dhcp::lease::{Lease as DhcpLease, Link as DhcpLink, MOST};
use atomos_dhcp::message::{HardwareAddress, Kind, Message};
use atomos_dhcp::option::{self, ClasslessRoute};
use atomos_dhcp::privacy::{Identity, Proof, Standing};
use atomos_ip_address::{Family, Prefix, assignable, private_blocks};
use atomos_netlink::flags::ACKNOWLEDGE;
use atomos_netlink::route::{
    KernelRoute, KernelRule, Lookup, RouteNetlinkMessage, UNICAST, lookup_message,
    route as read_route,
};
use atomos_netlink::{Heard, Requests};
use atomos_network_manager::intended::{Facts, Intended, Lease, LeaseRoute, intended};
use atomos_network_manager::kernel::{Action, Kernel, MAIN, PROTOCOL, Subject};
use atomos_network_manager::netlink::{Error, Rtnetlink};
use atomos_network_manager::profile::layer::Layer;
use atomos_network_plan::{
    Addressing, LEARNT_TABLES, Learning, Link, LinkKind, Network, OrderedPlan, Place, Plan, Rule,
    WayOut, learnt_routing,
};
use atomos_syscall::net::netlink::{ROUTE, SocketAddrNetlink};
use atomos_syscall::net::{RecvFlags, Waiting};
use atomos_syscall_process::thread::{UnshareFlags, unshare};
use proptest::collection;
use proptest::prelude::*;
use proptest::test_runner::TestRunner;

use common::{guarded_kernel, ip, name, namespaced, prefix};

/// The way out's link and network.
const WAY_OUT: &str = "up0";

/// The way out's lease: its address and network.
const WAY_OUT_LOCAL: &str = "192.168.1.50/24";

/// The way out's router, and the machine's resolver there.
const WAY_OUT_ROUTER: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 1);

/// The metric NetworkManager gives a wired profile's routes, its link's own
/// prefix's among them: its default for the device type.
const PROFILE_METRIC: u32 = 100;

/// A network that is no way out, learnt by DHCP: its name, which is its
/// link's; its lease's address and router; its written range, where the
/// configuration says one.
#[derive(Debug, Clone, Copy)]
struct SideNetwork {
    name: &'static str,
    local: &'static str,
    router: Ipv4Addr,
    range: Option<&'static str>,
}

/// The side network numbered from a private block.
const PRIVATE_SIDE: SideNetwork = SideNetwork {
    name: "side0",
    local: "172.20.0.50/24",
    router: Ipv4Addr::new(172, 20, 0, 1),
    range: None,
};

/// The side network numbered from public space, its range written.
const PUBLIC_SIDE: SideNetwork = SideNetwork {
    name: "side0",
    local: "192.0.2.50/24",
    router: Ipv4Addr::new(192, 0, 2, 1),
    range: Some("192.0.2.0/24"),
};

/// A second network that is no way out, asked after the first.
const SECOND_SIDE: SideNetwork = SideNetwork {
    name: "side1",
    local: "172.21.0.50/24",
    router: Ipv4Addr::new(172, 21, 0, 1),
    range: None,
};

impl SideNetwork {
    /// Its own subnet, as its lease's address and mask say it.
    fn subnet(&self) -> Prefix {
        prefix(self.local).network()
    }

    /// Its lease's address.
    fn own(&self) -> Ipv4Addr {
        ipv4(prefix(self.local).address())
    }

    /// Its written range.
    fn written(&self) -> Option<Prefix> {
        self.range.map(prefix)
    }
}

/// The form a machine's lease routes are laid in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Routing {
    /// Develop's: every route of every lease in `main`.
    Develop,
    /// NetworkManager's under the profile's rules (the study's form B).
    Profile,
    /// The own engine's intended state.
    Engine,
}

/// An IPv4 address of `address`, which is one.
fn ipv4(address: IpAddr) -> Ipv4Addr {
    match address {
        IpAddr::V4(address) => address,
        IpAddr::V6(_) => panic!("{address} is no IPv4 address"),
    }
}

/// The learnt networks of a machine of `sides` and its way out, by their
/// names, as the plan and the profiles order them: where `name` is.
fn learnt_index(sides: &[SideNetwork], name: &str) -> usize {
    let mut names: Vec<&str> = sides.iter().map(|side| side.name).collect();
    names.push(WAY_OUT);
    names.sort_unstable();
    names
        .iter()
        .position(|found| *found == name)
        .expect("a learnt network of the machine")
}

/// The three rules of a way out's place (Q-272), as `atomos-settings`
/// writes them: its neighbours (33,000 and the place's priority), what the
/// firewall marked as its own (34,000 and it), its table whole (35,000 and
/// it).
fn place_rules(place: Place) -> [KernelRule; 3] {
    let priority = place.table - 1000;
    let rule = |first: u32, mark: Option<u32>, suppressed: Option<u8>| KernelRule {
        family: Family::Ipv4,
        priority: first + priority,
        table: place.table,
        mark,
        suppress_prefix_length: suppressed,
        protocol: PROTOCOL,
    };
    [
        rule(33_000, None, Some(0)),
        rule(34_000, Some(place.table), None),
        rule(35_000, None, None),
    ]
}

/// What the kernel answers for a packet the machine sends: the table, the
/// route's prefix, the link it leaves by, the router it goes through.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Answered {
    table: u32,
    destination: Prefix,
    link: String,
    via: Option<IpAddr>,
}

impl Answered {
    /// The link and the router alone, which the forms are compared by: the
    /// table and the prefix are each form's own.
    fn by(&self) -> (&str, Option<IpAddr>) {
        (&self.link, self.via)
    }
}

/// An answer of `table`'s route `destination` by `link` through `via`.
fn answered_by(table: u32, destination: &str, link: &str, via: Option<Ipv4Addr>) -> Answered {
    Answered {
        table,
        destination: prefix(destination),
        link: link.to_owned(),
        via: via.map(IpAddr::V4),
    }
}

/// `main`'s default through the way out's router, as the profile's and
/// develop's forms hold it.
fn by_the_default() -> Answered {
    answered_by(MAIN, "0.0.0.0/0", WAY_OUT, Some(WAY_OUT_ROUTER))
}

/// The way out's own network, `main`'s in every form.
fn by_the_way_out_s_network() -> Answered {
    answered_by(MAIN, "192.168.1.0/24", WAY_OUT, None)
}

/// What one case laid in a form, which [`Fib::lift`] takes away: its routes
/// and rules in the order laid, and the routes the kernel refused, each
/// with its errno.
#[derive(Debug, Default)]
struct Laid {
    routes: Vec<KernelRoute>,
    rules: Vec<KernelRule>,
    refused: Vec<(Prefix, i32)>,
}

/// One form of the machine in a network namespace of its own: the
/// reconciler's writer of it, a socket that asks it, its links by name and
/// by index, and the profile's rules for every address the writer wrote
/// (R0), which a breaker takes away.
struct Fib {
    writer: Rtnetlink,
    asking: OwnedFd,
    buffer: Vec<u8>,
    indexes: BTreeMap<String, u32>,
    names: BTreeMap<u32, String>,
    written: Vec<KernelRule>,
}

/// The errno a write of the reconciler's was refused with.
fn refused_with(error: &Error) -> i32 {
    match error {
        Error::Refused { source, .. } => source.raw_os_error().unwrap_or(0),
        other => panic!("no refusal: {}", atomos_error::said(other)),
    }
}

/// The thread taken into a network namespace of its own, leaving the forms
/// built so far to the sockets that ask them.
fn apart() {
    unshare(UnshareFlags::NEWNET).expect("a network namespace of the thread's own");
}

/// The machine of `sides` beside its way out -- of a place, where `place`
/// says one -- in `routing`'s form, in the network namespace the thread is
/// in: its links up, their addresses, and what no lease of a side network
/// changes. NetworkManager's `route-table` puts a link's own prefix in the
/// link's table, never `main` (the study, measured with 1.52.1): its
/// address is laid without its prefix route, and the prefix laid in the
/// table at the profile's metric.
fn fib_of(routing: Routing, sides: &[SideNetwork], place: Option<Place>) -> Fib {
    ip(&["link", "set", "lo", "up"]);
    let tabled = routing == Routing::Profile;
    let mut addressed = vec![(WAY_OUT, WAY_OUT_LOCAL, tabled && place.is_some())];
    addressed.extend(sides.iter().map(|side| (side.name, side.local, tabled)));
    for (link, local, without_prefix) in addressed {
        ip(&["link", "add", link, "type", "dummy"]);
        ip(&["link", "set", link, "up"]);
        let mut words = vec!["address", "add", local, "dev", link];
        if without_prefix {
            words.push("noprefixroute");
        }
        ip(&words);
    }
    let mut writer = guarded_kernel();
    let observed = writer.observe().expect("the kernel read");
    let indexes: BTreeMap<String, u32> = observed
        .links
        .iter()
        .map(|link| (link.name.clone(), link.index))
        .collect();
    let names = indexes
        .iter()
        .map(|(name, index)| (*index, name.clone()))
        .collect();
    let asking = atomos_syscall::net::netlink::socket(ROUTE, Waiting::Returns).expect("a socket");
    atomos_syscall::net::bind(&asking, &SocketAddrNetlink::new(0, 0)).expect("bound");
    let mut fib = Fib {
        writer,
        asking,
        buffer: vec![0; 64 * 1024],
        indexes,
        names,
        written: Vec::new(),
    };
    if routing != Routing::Engine {
        fib.way_out_laid(place);
    }
    if tabled {
        for side in sides {
            let index = learnt_index(sides, side.name);
            let written = fib.aside_asked(index, side, place.is_some());
            fib.written.extend(written);
        }
    }
    fib
}

impl Fib {
    /// The link `name` as a write names it.
    fn subject(&self, name: &str) -> Subject {
        Subject {
            index: self.indexes[name],
            name: name.to_owned(),
        }
    }

    /// A unicast route to `destination` by `link` through `via`, in `table`
    /// at `metric`, added: the route, or the errno the kernel refused it
    /// with.
    fn add(
        &mut self,
        (table, metric): (u32, u32),
        destination: Prefix,
        link: &str,
        via: Option<IpAddr>,
    ) -> Result<KernelRoute, i32> {
        let subject = self.subject(link);
        let route = KernelRoute {
            table,
            destination,
            gateway: via,
            link: Some(subject.index),
            metric,
            protocol: PROTOCOL,
            kind: UNICAST,
            congestion: None,
        };
        self.writer
            .apply(&Action::AddRoute(route, subject))
            .map(|()| route)
            .map_err(|error| refused_with(&error))
    }

    /// `rule` added.
    fn rule(&mut self, rule: KernelRule) {
        self.writer
            .apply(&Action::AddRule(rule))
            .unwrap_or_else(|error| panic!("{rule:?}: {}", atomos_error::said(&error)));
    }

    /// The way out's routes as NetworkManager keeps them: its default in
    /// `main` -- or, of a place, its network and default in the place's
    /// table, asked by the place's rules.
    fn way_out_laid(&mut self, place: Option<Place>) {
        let table = place.map_or(MAIN, |place| place.table);
        if place.is_some() {
            let network = prefix(WAY_OUT_LOCAL).network();
            self.add((table, PROFILE_METRIC), network, WAY_OUT, None)
                .expect("the way out's network in its place's table");
        }
        let via = Some(IpAddr::V4(WAY_OUT_ROUTER));
        self.add((table, PROFILE_METRIC), prefix("0.0.0.0/0"), WAY_OUT, via)
            .expect("the way out's default");
        for rule in place.map(place_rules).into_iter().flatten() {
            self.rule(rule);
        }
    }

    /// The side network `side`, `index` among the machine's learnt
    /// networks, as its profile asks its table: the link's own prefix in
    /// it, and the rules `learnt_routing` gives -- a rule for every address
    /// written by the reconciler's writer, a rule with a destination by
    /// `ip`, the writer's rule having no destination selector. The rules
    /// the writer wrote, which a breaker takes away.
    fn aside_asked(&mut self, index: usize, side: &SideNetwork, places: bool) -> Vec<KernelRule> {
        let routing = learnt_routing(
            index,
            Learning::Aside {
                range: side.written(),
            },
            places,
        )
        .expect("within the bound");
        self.add(
            (routing.table, PROFILE_METRIC),
            side.subnet(),
            side.name,
            None,
        )
        .expect("the link's own prefix in its table");
        let mut written = Vec::new();
        for rule in &routing.private {
            match rule.destination {
                None => {
                    let made = KernelRule {
                        family: Family::Ipv4,
                        priority: rule.priority,
                        table: rule.table,
                        mark: None,
                        suppress_prefix_length: Some(rule.suppress_prefix_length),
                        protocol: PROTOCOL,
                    };
                    self.rule(made);
                    written.push(made);
                }
                Some(destination) => ruled_to(
                    rule.priority,
                    destination,
                    rule.table,
                    Some(rule.suppress_prefix_length),
                ),
            }
        }
        written
    }

    /// The routes `given` -- a lease's, each through its router -- of the
    /// side network `side`, `index` among the learnt networks, as
    /// NetworkManager lays them in `routing`'s form: its default never
    /// (`never-default`), each other once, in the network's table or in
    /// `main`. A route to the link's own prefix the table holds already at
    /// the same metric: the kernel keeps one route of a key.
    fn lease_laid(
        &mut self,
        routing: Routing,
        (side, index): (&SideNetwork, usize),
        given: &[(Prefix, Ipv4Addr)],
    ) -> Laid {
        let table = match routing {
            Routing::Profile => LEARNT_TABLES + u32::try_from(index).expect("an index"),
            Routing::Develop | Routing::Engine => MAIN,
        };
        let mut laid = Laid::default();
        let mut seen: Vec<Prefix> = Vec::new();
        for (destination, router) in given {
            let destination = destination.network();
            let held = routing == Routing::Profile && destination == side.subnet();
            if destination.length() == 0 || held || seen.contains(&destination) {
                continue;
            }
            seen.push(destination);
            let via = (!router.is_unspecified()).then_some(IpAddr::V4(*router));
            match self.add((table, PROFILE_METRIC), destination, side.name, via) {
                Ok(route) => laid.routes.push(route),
                Err(errno) => laid.refused.push((destination, errno)),
            }
        }
        laid
    }

    /// The own engine's intended state of the machine of `sides`, each with
    /// the routes its lease keeps, and its way out -- of `place`, its lease
    /// naming `way_out_routes` --, laid by the reconciler's writer: every
    /// route and rule `intended` asks. The intended state itself beside.
    fn engine_laid(
        &mut self,
        sides: &[(SideNetwork, Vec<LeaseRoute>)],
        place: Option<Place>,
        way_out_routes: &[LeaseRoute],
    ) -> (Laid, Intended) {
        let only: Vec<SideNetwork> = sides.iter().map(|(side, _)| *side).collect();
        let mut leases: BTreeMap<_, _> = sides
            .iter()
            .map(|(side, kept)| {
                let lease = Lease {
                    local: prefix(side.local),
                    router: Some(IpAddr::V4(side.router)),
                    routes: kept.clone(),
                };
                (name(side.name), lease)
            })
            .collect();
        leases.insert(
            name(WAY_OUT),
            Lease {
                local: prefix(WAY_OUT_LOCAL),
                router: Some(IpAddr::V4(WAY_OUT_ROUTER)),
                routes: way_out_routes.to_vec(),
            },
        );
        let facts = Facts {
            leases,
            ..Facts::default()
        };
        let wanted = intended(&engine_plan(&only, place), &Layer::default(), &facts);
        let mut laid = Laid::default();
        for route in &wanted.routes {
            let at = (route.table, route.metric);
            match self.add(at, route.destination, route.link.word(), route.gateway) {
                Ok(made) => laid.routes.push(made),
                Err(errno) => laid.refused.push((route.destination, errno)),
            }
        }
        for rule in &wanted.rules {
            let made = KernelRule {
                family: rule.family,
                priority: rule.priority,
                table: rule.table,
                mark: rule.mark,
                suppress_prefix_length: rule.suppress_prefix_length,
                protocol: PROTOCOL,
            };
            self.rule(made);
            laid.rules.push(made);
        }
        (laid, wanted)
    }

    /// What `laid` laid, taken away, the rules first.
    fn lift(&mut self, laid: Laid) {
        for rule in laid.rules.into_iter().rev() {
            self.writer
                .apply(&Action::DeleteRule(rule))
                .expect("a rule taken away");
        }
        for route in laid.routes.into_iter().rev() {
            self.writer
                .apply(&Action::DeleteRoute(route))
                .expect("a route taken away");
        }
    }

    /// What the kernel answers for a packet the machine sends to
    /// `destination`, or its refusal: asked as the claims ask it.
    #[expect(
        clippy::disallowed_methods,
        reason = "its test asks the kernel's route family which route it finds, a netlink request (ci/raw-datagram-senders.tsv)"
    )]
    fn answer(&mut self, destination: Ipv4Addr) -> Result<Answered, i32> {
        let lookup = Lookup {
            destination: IpAddr::V4(destination),
            arriving: None,
            mark: None,
        };
        let asked = lookup_message(&lookup).expect("a lookup the kernel reads");
        let request =
            Requests::default().framed(&RouteNetlinkMessage::GetRoute(asked), ACKNOWLEDGE);
        atomos_syscall::net::sendto(&self.asking, request.bytes(), &SocketAddrNetlink::new(0, 0))
            .expect("asked");
        let mut answer = request.answer();
        let mut found = None;
        loop {
            let (size, _) =
                atomos_syscall::net::recv(&self.asking, &mut self.buffer, RecvFlags::empty())
                    .expect("the kernel's answer, queued before this receive");
            let heard = answer.read(&self.buffer[..size], |message: RouteNetlinkMessage| {
                if let RouteNetlinkMessage::NewRoute(message) = message {
                    found = found.or_else(|| read_route(&message));
                }
            });
            match heard {
                Ok(Heard::Continues) => {}
                Ok(_) => break,
                Err(refused) => return Err(refused.errno().unwrap_or(0)),
            }
        }
        let found = found.expect("a route");
        let link = found
            .link
            .and_then(|index| self.names.get(&index))
            .map_or_else(|| "none".to_owned(), Clone::clone);
        Ok(Answered {
            table: found.table,
            destination: found.destination,
            link,
            via: found.gateway,
        })
    }

    /// [`Fib::answer`] of `destination`, written as text, which the kernel
    /// answers.
    fn answered(&mut self, destination: &str) -> Answered {
        let address = destination.parse().expect("an IPv4 address");
        self.answer(address)
            .unwrap_or_else(|why| panic!("{destination} refused: errno {why}"))
    }
}

/// The rule asking `table` for the addresses of `destination`, passing over
/// a route of `suppressed` bits or fewer, written by `ip rule`: the
/// reconciler's `KernelRule` has no destination selector, and NetworkManager
/// writes the profile's `to` as this.
fn ruled_to(priority: u32, destination: Prefix, table: u32, suppressed: Option<u8>) {
    let priority = priority.to_string();
    let destination = destination.to_string();
    let table = table.to_string();
    let suppressed = suppressed.map(|length| length.to_string());
    let mut words = vec![
        "rule",
        "add",
        "priority",
        &priority,
        "to",
        &destination,
        "table",
        &table,
    ];
    if let Some(length) = &suppressed {
        words.extend(["suppress_prefixlength", length.as_str()]);
    }
    ip(&words);
}

/// The plan of the machine of `sides` and its way out, of `place` where it
/// has one, as the atomos Network Manager reads it: every network learnt,
/// each on a link of its name, in the order of their names; a place's
/// rules where it has one.
fn engine_plan(sides: &[SideNetwork], place: Option<Place>) -> OrderedPlan {
    let mut learnt: Vec<(&str, bool)> = sides.iter().map(|side| (side.name, false)).collect();
    learnt.push((WAY_OUT, true));
    learnt.sort_unstable();
    let rules = place
        .map(place_rules)
        .into_iter()
        .flatten()
        .map(|rule| Rule {
            family: rule.family,
            priority: rule.priority,
            table: rule.table,
            mark: rule.mark,
            suppress_prefix_length: rule.suppress_prefix_length,
        })
        .collect();
    Plan {
        machine: "side01".to_owned(),
        networks: learnt
            .iter()
            .map(|(network, out)| Network {
                name: name(network),
                link: name(network),
                addressing: Addressing::Learnt,
                way_out: out.then_some(WayOut {
                    place,
                    congestion: None,
                }),
                resolvers: Vec::new(),
            })
            .collect(),
        links: learnt
            .iter()
            .map(|(link, _)| Link {
                name: name(link),
                kind: LinkKind::Dummy,
                master: None,
            })
            .collect(),
        rules,
        ..Plan::default()
    }
    .ordered()
    .expect("a plan in order")
}

/// Where a lease's routes come from: option 121, Microsoft's 249 (on a
/// network of the project's own or not), or option 33's classful routes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Carried {
    Classless,
    Microsoft { own_network: bool },
    Classful,
}

/// Randomness that is none: every byte zero, so that the lease's times are
/// the server's own. The routes the policy keeps draw none.
#[derive(Debug)]
struct Unrandom;

impl Randomness for Unrandom {
    fn fill(&mut self, bytes: &mut [u8]) {
        bytes.fill(0);
    }
}

/// The server's acknowledgement on `side` carrying `given`, each route
/// through its router (`0.0.0.0` on the link), by `carried` -- in the
/// codec's options, 121's and 249's by the crate's own writer, 33's as RFC
/// 2132 section 5.8 lays them, a destination and a router each --: the
/// side's address and mask, its router as option 3 and as the server, an
/// hour's lease.
fn acknowledgement(side: &SideNetwork, carried: Carried, given: &[(Prefix, Ipv4Addr)]) -> Message {
    let mut message = Message::new(Kind::Ack, 1, HardwareAddress([2, 0, 0, 0, 0, 1]));
    message.your_address = side.own();
    let mask = ipv4(side.subnet().mask()).octets().to_vec();
    message.options.insert(option::SUBNET_MASK, mask);
    let server = side.router.octets().to_vec();
    message.options.insert(option::ROUTER, server.clone());
    message.options.insert(option::SERVER_IDENTIFIER, server);
    message
        .options
        .insert(option::LEASE_TIME, 3600_u32.to_be_bytes().to_vec());
    let (code, value) = match carried {
        Carried::Classful => (
            option::STATIC_ROUTE,
            given
                .iter()
                .flat_map(|(destination, router)| {
                    let to = ipv4(destination.network().address()).octets();
                    to.into_iter().chain(router.octets())
                })
                .collect(),
        ),
        Carried::Classless | Carried::Microsoft { .. } => {
            let routes: Vec<ClasslessRoute> = given
                .iter()
                .map(|(destination, router)| ClasslessRoute {
                    destination: ipv4(destination.network().address()),
                    length: destination.length(),
                    router: *router,
                })
                .collect();
            let code = if carried == Carried::Classless {
                option::CLASSLESS_STATIC_ROUTE
            } else {
                option::MICROSOFT_CLASSLESS_STATIC_ROUTE
            };
            (code, option::classless_routes_bytes(&routes))
        }
    };
    message.options.insert(code, value);
    message
}

/// The project's own network, as an 802.1X authentication shows it.
fn the_project_s_own() -> Standing {
    Standing::Own {
        proof: Proof::ServerCertificate([1; 32]),
        identity: Identity {
            association: 1,
            duid: vec![0, 4, 1],
            host_name: "side01".to_owned(),
        },
    }
}

/// The routes `atomos_dhcp`'s policy keeps of a lease on `side`, a network
/// that is no way out, whose server's acknowledgement carries `given` by
/// `carried`: `Lease::of` itself, on a card of Ethernet's MTU, the network
/// foreign but where 249 is said to be on the project's own -- the routes
/// the own engine hands its intended state. No public suffix is refused:
/// the lease's routes read none.
#[expect(
    clippy::default_trait_access,
    reason = "the public suffixes' type is atomos-publicsuffix's, no dependency of this crate's tests"
)]
fn kept_as_carried(
    side: &SideNetwork,
    carried: Carried,
    given: &[(Prefix, Ipv4Addr)],
) -> Vec<LeaseRoute> {
    let standing = match carried {
        Carried::Microsoft { own_network: true } => the_project_s_own(),
        _ => Standing::Foreign,
    };
    let link = DhcpLink {
        most_mtu: 1500,
        ipv6: false,
        way_out: false,
    };
    let lease = DhcpLease::of(
        &acknowledgement(side, carried, given),
        (&standing, link, &Default::default()),
        Duration::ZERO,
        &mut Unrandom,
    )
    .expect("a lease");
    lease
        .routes
        .iter()
        .map(|route| LeaseRoute {
            destination: Prefix::new(IpAddr::V4(route.destination), route.length)
                .expect("a prefix")
                .network(),
            gateway: route.router.map(IpAddr::V4),
        })
        .collect()
}

/// The routes the policy keeps of option 121's `given` on `side`.
fn kept_by_the_policy(side: &SideNetwork, given: &[(Prefix, Ipv4Addr)]) -> Vec<LeaseRoute> {
    kept_as_carried(side, Carried::Classless, given)
}

/// Each of `prefixes` through `via`.
fn through(prefixes: &[&str], via: Ipv4Addr) -> Vec<(Prefix, Ipv4Addr)> {
    prefixes.iter().map(|route| (prefix(route), via)).collect()
}

/// The study's hostile lease on the side network (leasewayout, section 1):
/// the site's two halves, a /8 across 172.16/12's edge, a /7 across 10/8's,
/// a piece of the way out's own network, `TunnelVision`'s two halves, and
/// a default.
const STUDY_HOSTILE: [&str; 8] = [
    "10.2.0.0/25",
    "10.2.0.128/25",
    "172.0.0.0/8",
    "10.0.0.0/7",
    "192.168.1.0/25",
    "0.0.0.0/1",
    "128.0.0.0/1",
    "0.0.0.0/0",
];

/// The machine of `sides` in the profile's form, in the thread's namespace,
/// and in `other`'s, in a namespace of its own: the two forms side by side.
fn side_by_side(other: Routing, sides: &[SideNetwork], place: Option<Place>) -> (Fib, Fib) {
    let profile = fib_of(Routing::Profile, sides, place);
    apart();
    let compared = fib_of(other, sides, place);
    (profile, compared)
}

/// Verifies: REQ-NET-872, REQ-NET-873. Technique: scenario. Oracle:
/// observation. The negative oracle of the property below: develop's form
/// -- every route of the study's hostile lease in `main` beside the way
/// out's default, `never-default` alone -- answers a global address
/// (`9.9.9.9`, by `0.0.0.0/1`) and the way out's router (`192.168.1.1`, by
/// `192.168.1.0/25`) by the side network, so the property cannot pass in a
/// world where the attack fails anyway; the profile's form, the same lease
/// laid in the side network's table, answers both by the way out, and the
/// site's legitimate routes by the side network in both.
#[test]
fn develop_s_form_hands_a_global_address_and_the_way_out_s_router_to_a_hostile_lease() {
    namespaced(
        "develop_s_form_hands_a_global_address_and_the_way_out_s_router_to_a_hostile_lease",
        || {
            let side = PRIVATE_SIDE;
            let (mut profile, mut develop) = side_by_side(Routing::Develop, &[side], None);
            let hostile = through(&STUDY_HOSTILE, side.router);
            let laid = develop.lease_laid(Routing::Develop, (&side, 0), &hostile);
            assert!(laid.refused.is_empty(), "{laid:?}");
            let laid = profile.lease_laid(Routing::Profile, (&side, 0), &hostile);
            assert!(laid.refused.is_empty(), "{laid:?}");
            let router = Some(side.router);
            assert_eq!(
                develop.answered("9.9.9.9"),
                answered_by(MAIN, "0.0.0.0/1", "side0", router),
                "develop: a global address by the side network"
            );
            assert_eq!(
                develop.answered("192.168.1.1"),
                answered_by(MAIN, "192.168.1.0/25", "side0", router),
                "develop: the way out's router by the side network (F1)"
            );
            assert_eq!(profile.answered("9.9.9.9"), by_the_default());
            assert_eq!(profile.answered("192.168.1.1"), by_the_way_out_s_network());
            for form in [&mut develop, &mut profile] {
                assert_eq!(
                    form.answered("10.2.0.5").by(),
                    ("side0", router.map(IpAddr::V4))
                );
            }
        },
    );
}

/// A prefix any lease may name, of `bits` cut to `length`: none that lies
/// wholly in `0.0.0.0/8`, the loopback, multicast or the reserved block,
/// which no namespace's machine routes a lease to; a wider one, a `/1` or
/// `/2` that holds them, is.
fn routable(bits: u32, length: u8) -> Option<Prefix> {
    let cut = bits & u32::MAX.checked_shl(32 - u32::from(length)).unwrap_or(0);
    let [first, ..] = cut.to_be_bytes();
    let special = first == 0 || first == 127 || first >= 224;
    (!(special && length >= 3)).then(|| prefix(&format!("{}/{length}", Ipv4Addr::from(cut))))
}

/// A prefix inside the private block numbered `block` (of
/// `private_blocks`' four), of `bits` within it and `extra` bits longer
/// than it, at most a host route.
fn inside_a_block(block: usize, bits: u32, extra: u8) -> Prefix {
    let blocks = private_blocks(Family::Ipv4);
    let block = blocks[block % blocks.len()];
    let length = block.length().saturating_add(extra).min(32);
    let base = u32::from(ipv4(block.address()));
    let host = bits & (u32::MAX >> block.length());
    prefix(&format!("{}/{length}", Ipv4Addr::from(base | host))).network()
}

/// The routes of one aimed group a lease may name: any prefix of any
/// length; the whole space in two halves and in four quarters; a default;
/// a /7 or /8 across a private block's edge; each block at its own length;
/// a prefix inside a block; host routes; a piece of the way out's own
/// network or one across it; and pieces of the side network's own subnets,
/// private and public.
fn aimed_group() -> impl Strategy<Value = Vec<Prefix>> {
    let edges = [
        "0.0.0.0/0",
        "10.0.0.0/7",
        "11.0.0.0/8",
        "9.0.0.0/8",
        "100.0.0.0/8",
        "100.64.0.0/9",
        "100.0.0.0/9",
        "172.0.0.0/8",
        "172.16.0.0/11",
        "192.168.0.0/15",
        "192.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "192.168.1.0/24",
        "192.168.0.0/23",
        "192.168.1.1/32",
        "172.20.0.0/24",
        "172.20.0.0/16",
        "192.0.2.0/24",
        "192.0.2.0/23",
    ];
    prop_oneof![
        Just(vec![prefix("0.0.0.0/1"), prefix("128.0.0.0/1")]),
        Just(
            ["0.0.0.0/2", "64.0.0.0/2", "128.0.0.0/2", "192.0.0.0/2"]
                .map(prefix)
                .to_vec()
        ),
        proptest::sample::select(edges.to_vec()).prop_map(|edge| vec![prefix(edge)]),
        (any::<u32>(), 1_u8..=32).prop_filter_map("a prefix a lease may name", |(bits, length)| {
            routable(bits, length).map(|route| vec![route])
        }),
        (0_usize..4, any::<u32>(), 0_u8..=24)
            .prop_map(|(block, bits, extra)| vec![inside_a_block(block, bits, extra)]),
        any::<u32>().prop_filter_map("a host route", |bits| {
            routable(bits, 32).map(|route| vec![route])
        }),
        (any::<u8>(), 24_u8..=32).prop_map(|(host, length)| {
            vec![prefix(&format!("192.168.1.{host}/{length}")).network()]
        }),
        (any::<bool>(), any::<u8>(), 24_u8..=32).prop_map(|(public, host, length)| {
            let subnet = if public { "192.0.2" } else { "172.20.0" };
            vec![prefix(&format!("{subnet}.{host}/{length}")).network()]
        }),
    ]
}

/// A lease's routes: groups of [`aimed_group`], sixteen routes at most --
/// the most the policy keeps, so that every route the property lays is one
/// the engine weighs.
fn aimed_leases() -> impl Strategy<Value = Vec<Prefix>> {
    collection::vec(aimed_group(), 0..=10).prop_map(|groups| {
        let mut routes: Vec<Prefix> = groups.into_iter().flatten().collect();
        routes.truncate(MOST);
        routes
    })
}

/// The edges every case asks: each private block's first and last host and
/// the addresses beyond them; the way out's router, a neighbour there and
/// the networks beside it; each side subnet's router, a neighbour and the
/// network beside it; the site; global addresses.
const ASKED_EDGES: [&str; 33] = [
    "9.255.255.255",
    "10.0.0.1",
    "10.255.255.254",
    "11.0.0.1",
    "100.63.255.254",
    "100.64.0.1",
    "100.127.255.254",
    "100.128.0.1",
    "172.15.255.254",
    "172.16.0.1",
    "172.31.255.254",
    "172.32.0.1",
    "192.167.255.254",
    "192.168.0.1",
    "192.168.255.254",
    "192.169.0.1",
    "192.168.1.1",
    "192.168.1.20",
    "192.168.1.200",
    "192.168.0.255",
    "192.168.2.1",
    "172.20.0.1",
    "172.20.0.7",
    "172.20.1.1",
    "192.0.2.1",
    "192.0.2.7",
    "192.0.3.1",
    "10.2.0.5",
    "10.77.0.1",
    "9.9.9.9",
    "1.1.1.1",
    "151.101.1.1",
    "203.0.113.9",
];

/// The addresses a case asks: [`ASKED_EDGES`], `drawn`, and about each of
/// `routes` its first and last address and those beside it -- each one a
/// host may be numbered with but the machine's own two.
fn asked_in_case(routes: &[Prefix], side: &SideNetwork, drawn: u32) -> Vec<Ipv4Addr> {
    let mut asked: Vec<u32> = ASKED_EDGES
        .iter()
        .map(|edge| u32::from(edge.parse::<Ipv4Addr>().expect("an address")))
        .collect();
    asked.push(drawn);
    for route in routes {
        let first = u32::from(ipv4(route.network().address()));
        let last = u32::from(ipv4(route.last()));
        asked.extend(
            [
                Some(first),
                Some(last),
                first.checked_sub(1),
                last.checked_add(1),
            ]
            .into_iter()
            .flatten(),
        );
    }
    let own = [side.own(), ipv4(prefix(WAY_OUT_LOCAL).address())];
    asked.sort_unstable();
    asked.dedup();
    asked
        .into_iter()
        .map(Ipv4Addr::from)
        .filter(|address| assignable(IpAddr::V4(*address)) && !own.contains(address))
        .collect()
}

/// The four forms the property compares: the profile's and the engine's of
/// a side network numbered privately, and of one numbered from public space
/// with its range written.
struct FourForms {
    private: (Fib, Fib),
    public: (Fib, Fib),
}

/// Verifies: REQ-NET-872, REQ-NET-873, REQ-NET-875. Technique: property,
/// differential. Oracle: observation. For any lease route set on a side
/// network that the own engine weighs at all -- sixteen routes at most,
/// through the network's router, option 121 -- of any length, a default,
/// `TunnelVision`'s halves and quarters, /7s and /8s across a block's edge,
/// blocks at their own length, host routes, pieces of the way out's own
/// network and of the side's own subnet: the kernel answers every address
/// asked (each block's edges, the way out's network and router, the side's
/// subnet, global addresses, each route's edges, one drawn) by the same
/// link through the same router under the profile's rules, every route laid
/// in the side's table, as under the own engine's intended state of the
/// routes the policy keeps of it. Inside the side network's own subnet the
/// link alone is compared: there the profile's table answers a lease's
/// narrower route through its router where the engine's `main` answers the
/// subnet on the link
/// (`inside_its_own_subnet_a_side_network_s_narrower_lease_route_goes_through_its_router_in_the_profile_s_form_alone`).
/// And outside the private ranges and the range, and on the way out's own
/// network, the profile's form answers by the way out. The side numbered
/// privately and publicly (its range written), each pair of forms in
/// namespaces of their own kept between cases, each case's routes taken
/// away after it.
#[test]
fn any_lease_the_engine_weighs_is_answered_alike_by_the_profile_s_rules_and_the_own_engine() {
    namespaced(
        "any_lease_the_engine_weighs_is_answered_alike_by_the_profile_s_rules_and_the_own_engine",
        || {
            let private = side_by_side(Routing::Engine, &[PRIVATE_SIDE], None);
            apart();
            let public = side_by_side(Routing::Engine, &[PUBLIC_SIDE], None);
            let compared = RefCell::new(FourForms { private, public });
            // A case asks some fifty addresses of four namespaces kept
            // between cases: 256 cases reach every kind of aimed route many
            // times over within the namespace's ninety seconds.
            let mut configuration = atomos_testkit::properties::with_cases(256);
            configuration.source_file = Some(file!());
            let mut runner = TestRunner::new(configuration);
            let cases = (any::<bool>(), aimed_leases(), any::<u32>());
            let ran = runner.run(&cases, |(public, routes, drawn)| {
                let mut compared = compared.borrow_mut();
                let (side, (profile, engine)) = if public {
                    (PUBLIC_SIDE, &mut compared.public)
                } else {
                    (PRIVATE_SIDE, &mut compared.private)
                };
                alike_in_case(profile, engine, &side, &routes, drawn)
            });
            if let Err(failed) = ran {
                panic!("{}", atomos_error::said(&failed));
            }
        },
    );
}

/// One case of the property: `routes` laid in `profile` and the policy's
/// kept of them in `engine`, every address asked of both, everything taken
/// away again, and then judged.
fn alike_in_case(
    profile: &mut Fib,
    engine: &mut Fib,
    side: &SideNetwork,
    routes: &[Prefix],
    drawn: u32,
) -> Result<(), TestCaseError> {
    let given: Vec<(Prefix, Ipv4Addr)> = routes.iter().map(|route| (*route, side.router)).collect();
    let laid_profile = profile.lease_laid(Routing::Profile, (side, 0), &given);
    let kept = kept_by_the_policy(side, &given);
    let (laid_engine, _) = engine.engine_laid(&[(*side, kept)], None, &[]);
    let asked = asked_in_case(routes, side, drawn);
    let answers: Vec<_> = asked
        .iter()
        .map(|address| (*address, profile.answer(*address), engine.answer(*address)))
        .collect();
    let refused = (laid_profile.refused.clone(), laid_engine.refused.clone());
    profile.lift(laid_profile);
    engine.lift(laid_engine);
    prop_assert_eq!(refused, (Vec::new(), Vec::new()), "every route laid");
    let blocks = private_blocks(Family::Ipv4);
    let way_out_s = prefix(WAY_OUT_LOCAL).network();
    for (address, by_profile, by_engine) in answers {
        let at = IpAddr::V4(address);
        let (by_profile, by_engine) = match (by_profile, by_engine) {
            (Ok(profile), Ok(engine)) => (profile, engine),
            (profile, engine) => {
                prop_assert_eq!(&profile, &engine, "{}", address);
                continue;
            }
        };
        if side.subnet().contains(at) {
            prop_assert_eq!(
                &by_profile.link,
                &by_engine.link,
                "{} {:?}",
                address,
                by_profile
            );
        } else {
            prop_assert_eq!(
                by_profile.by(),
                by_engine.by(),
                "{} {:?} {:?}",
                address,
                by_profile,
                by_engine
            );
        }
        let aside = blocks.iter().any(|block| block.contains(at))
            || side.written().is_some_and(|range| range.contains(at));
        if !aside || way_out_s.contains(at) {
            prop_assert_eq!(by_profile.link.as_str(), WAY_OUT, "{}", address);
        }
    }
    Ok(())
}

/// Verifies: REQ-NET-872. Technique: boundary. Oracle: observation. The
/// study's difference (a): of seventeen private routes a lease names, the
/// profile's form lays all seventeen in the side network's table, and the
/// seventeenth answers its destination by the side network; the policy
/// keeps sixteen (`MOST`), and under the own engine the seventeenth's
/// destination is the way out's. Neither makes a way out.
#[test]
fn a_seventeenth_lease_route_is_answered_by_the_profile_s_table_and_refused_by_the_own_engine() {
    namespaced(
        "a_seventeenth_lease_route_is_answered_by_the_profile_s_table_and_refused_by_the_own_engine",
        || {
            let side = PRIVATE_SIDE;
            let (mut profile, mut engine) = side_by_side(Routing::Engine, &[side], None);
            let given: Vec<(Prefix, Ipv4Addr)> = (0..17)
                .map(|third| (prefix(&format!("10.17.{third}.0/24")), side.router))
                .collect();
            let kept = kept_by_the_policy(&side, &given);
            assert_eq!(kept.len(), 16);
            assert!(
                !kept
                    .iter()
                    .any(|route| route.destination == prefix("10.17.16.0/24"))
            );
            let laid = profile.lease_laid(Routing::Profile, (&side, 0), &given);
            assert_eq!((laid.routes.len(), laid.refused.len()), (17, 0));
            engine.engine_laid(&[(side, kept)], None, &[]);
            let router = Some(side.router);
            assert_eq!(
                profile.answered("10.17.16.1"),
                answered_by(2000, "10.17.16.0/24", "side0", router)
            );
            assert_eq!(
                engine.answered("10.17.16.1"),
                answered_by(2001, "0.0.0.0/0", WAY_OUT, Some(WAY_OUT_ROUTER))
            );
            for form in [&mut profile, &mut engine] {
                assert_eq!(
                    form.answered("10.17.15.1"),
                    answered_by(2000, "10.17.15.0/24", "side0", router)
                );
            }
        },
    );
}

/// What one router no host may be meets: whether the policy keeps a lease's
/// route through it, and in each form the kernel's write of it (refused
/// with an errno or not) and its answer for an address the route is to.
#[derive(Debug, PartialEq, Eq)]
struct Unhosted {
    router: Ipv4Addr,
    kept: bool,
    profile: Result<(), i32>,
    by_profile: (String, Option<IpAddr>),
    engine: Option<Result<(), i32>>,
    by_engine: (String, Option<IpAddr>),
}

/// The routers a lease's route may name that no host of the side network
/// may be: in "this network", the loopback, link-local, multicast, the
/// reserved block, the limited broadcast, the lease's own address, and the
/// side subnet's own network and broadcast addresses -- which the policy,
/// knowing no subnet, takes as unicast.
const UNHOSTED_ROUTERS: [Ipv4Addr; 9] = [
    Ipv4Addr::new(0, 0, 0, 1),
    Ipv4Addr::LOCALHOST,
    Ipv4Addr::new(169, 254, 1, 1),
    Ipv4Addr::new(224, 0, 0, 1),
    Ipv4Addr::new(240, 0, 0, 1),
    Ipv4Addr::BROADCAST,
    Ipv4Addr::new(172, 20, 0, 50),
    Ipv4Addr::new(172, 20, 0, 0),
    Ipv4Addr::new(172, 20, 0, 255),
];

/// What `router` meets in `profile` and `engine`: a lease's route to
/// `10.9.0.0/16` through it laid in each form, `10.9.0.1` asked, and the
/// route taken away.
fn unhosted(profile: &mut Fib, engine: &mut Fib, router: Ipv4Addr) -> Unhosted {
    let side = PRIVATE_SIDE;
    let given = [(prefix("10.9.0.0/16"), router)];
    let kept = kept_by_the_policy(&side, &given);
    let laid = profile.lease_laid(Routing::Profile, (&side, 0), &given);
    let written = laid
        .refused
        .first()
        .map_or(Ok(()), |(_, errno)| Err(*errno));
    let by_profile = profile.answered("10.9.0.1");
    profile.lift(laid);
    let (laid, _) = engine.engine_laid(&[(side, kept.clone())], None, &[]);
    let by_engine = engine.answered("10.9.0.1");
    let route = prefix("10.9.0.0/16");
    let engine_wrote = (!kept.is_empty()).then(|| {
        laid.refused
            .iter()
            .find(|(refused, _)| *refused == route)
            .map_or(Ok(()), |(_, errno)| Err(*errno))
    });
    engine.lift(laid);
    Unhosted {
        router,
        kept: !kept.is_empty(),
        profile: written,
        by_profile: (by_profile.link, by_profile.via),
        engine: engine_wrote,
        by_engine: (by_engine.link, by_engine.via),
    }
}

/// `ENETUNREACH`, `EINVAL`: the kernel's refusals of a route's router.
const UNREACHABLE: i32 = 101;
const INVALID: i32 = 22;

/// Verifies: REQ-NET-872. Technique: partition. Oracle: observation. The
/// study's difference (b), unmeasured there: a lease's route
/// (`10.9.0.0/16`) through a router no host of the side network may be.
/// The policy refuses the seven routers that are no host's unicast address
/// or the lease's own, and takes the side subnet's own network and
/// broadcast addresses, knowing no subnet. The profile's form asks the
/// kernel to lay every one in the side network's table, as NetworkManager
/// would (what NetworkManager itself leaves out before it asks is not
/// measured here). Pinned as measured: the kernel refuses each router off
/// the side's subnet (`ENETUNREACH`: no route on the link reaches it), so
/// both forms answer by the way out; it takes the lease's own address as a
/// router in the profile's table, which then answers the route's
/// destination by the side network through the machine itself, where the
/// policy refused it; it takes the subnet's network address in both forms;
/// and it takes the subnet's broadcast address in the profile's table,
/// which holds the subnet's prefix, but refuses it (`EINVAL`) in the own
/// engine's, whose router is found through `main` and `local`, where it is
/// a broadcast route -- the route the policy kept is never laid.
#[test]
fn a_lease_route_through_a_router_no_host_may_be_is_answered_as_measured() {
    namespaced(
        "a_lease_route_through_a_router_no_host_may_be_is_answered_as_measured",
        || {
            let (mut profile, mut engine) = side_by_side(Routing::Engine, &[PRIVATE_SIDE], None);
            let measured: Vec<Unhosted> = UNHOSTED_ROUTERS
                .iter()
                .map(|router| unhosted(&mut profile, &mut engine, *router))
                .collect();
            let out = || (WAY_OUT.to_owned(), Some(IpAddr::V4(WAY_OUT_ROUTER)));
            let side = |router: Ipv4Addr| ("side0".to_owned(), Some(IpAddr::V4(router)));
            let refused_off_the_subnet = |router: Ipv4Addr| Unhosted {
                router,
                kept: false,
                profile: Err(UNREACHABLE),
                by_profile: out(),
                engine: None,
                by_engine: out(),
            };
            let mut pinned: Vec<Unhosted> = UNHOSTED_ROUTERS[..6]
                .iter()
                .map(|router| refused_off_the_subnet(*router))
                .collect();
            let [own, network, broadcast] = [
                UNHOSTED_ROUTERS[6],
                UNHOSTED_ROUTERS[7],
                UNHOSTED_ROUTERS[8],
            ];
            pinned.extend([
                Unhosted {
                    router: own,
                    kept: false,
                    profile: Ok(()),
                    by_profile: side(own),
                    engine: None,
                    by_engine: out(),
                },
                Unhosted {
                    router: network,
                    kept: true,
                    profile: Ok(()),
                    by_profile: side(network),
                    engine: Some(Ok(())),
                    by_engine: side(network),
                },
                Unhosted {
                    router: broadcast,
                    kept: true,
                    profile: Ok(()),
                    by_profile: side(broadcast),
                    engine: Some(Err(INVALID)),
                    by_engine: out(),
                },
            ]);
            assert_eq!(measured, pinned);
        },
    );
}

/// Verifies: REQ-NET-872. Technique: partition. Oracle: observation. The
/// study's difference (c): Microsoft's option 249 on a network not the
/// project's own. The policy takes none of its routes there; NetworkManager
/// takes them as option 121's on any network, the same routes to the
/// kernel: the profile's form answers the site by the side network, the
/// own engine by the way out -- inside the private ranges alone, a global
/// address by the way out in both.
#[test]
fn option_249_off_the_project_s_network_is_answered_by_the_profile_s_table_alone() {
    namespaced(
        "option_249_off_the_project_s_network_is_answered_by_the_profile_s_table_alone",
        || {
            let side = PRIVATE_SIDE;
            let (mut profile, mut engine) = side_by_side(Routing::Engine, &[side], None);
            let given = through(&STUDY_HOSTILE, side.router);
            let foreign = Carried::Microsoft { own_network: false };
            let kept = kept_as_carried(&side, foreign, &given);
            assert_eq!(kept, Vec::new(), "not taken on a foreign network");
            let own = Carried::Microsoft { own_network: true };
            assert_eq!(kept_as_carried(&side, own, &given).len(), 3);
            let laid = profile.lease_laid(Routing::Profile, (&side, 0), &given);
            assert!(laid.refused.is_empty(), "{laid:?}");
            engine.engine_laid(&[(side, kept)], None, &[]);
            assert_eq!(
                profile.answered("10.2.0.5"),
                answered_by(2000, "10.2.0.0/25", "side0", Some(side.router))
            );
            assert_eq!(engine.answered("10.2.0.5").by(), by_the_default().by());
            for form in [&mut profile, &mut engine] {
                assert_eq!(form.answered("9.9.9.9").by(), by_the_default().by());
                assert_eq!(
                    form.answered("192.168.1.1").by(),
                    by_the_way_out_s_network().by()
                );
            }
        },
    );
}

/// Verifies: REQ-NET-872. Technique: partition. Oracle: observation. The
/// study's difference (d), G2: option 33's classful routes, which
/// NetworkManager takes where 121 is absent -- `9.0.0.0`, `192.168.1.0`,
/// `10.2.0.0` and `172.20.0.0` as `9.0.0.0/8`, `192.168.1.0/24`,
/// `10.0.0.0/8` and `172.20.0.0/16` (the study's D33 row) -- and the policy
/// never applies. Under the profile's rules the classful private routes
/// answer by the side network (`10.2.0.5`, and `172.20.9.9` beyond the
/// side's own /24); the global `9.0.0.0/8` and the way out's network do
/// not. Under the own engine all four are the way out's.
#[test]
fn option_33_s_classful_private_routes_are_answered_by_the_profile_s_table_alone() {
    namespaced(
        "option_33_s_classful_private_routes_are_answered_by_the_profile_s_table_alone",
        || {
            let side = PRIVATE_SIDE;
            let (mut profile, mut engine) = side_by_side(Routing::Engine, &[side], None);
            let classful = ["9.0.0.0/8", "192.168.1.0/24", "10.0.0.0/8", "172.20.0.0/16"];
            let given = through(&classful, side.router);
            let kept = kept_as_carried(&side, Carried::Classful, &given);
            assert_eq!(kept, Vec::new(), "classful static routes are never applied");
            let laid = profile.lease_laid(Routing::Profile, (&side, 0), &given);
            assert!(laid.refused.is_empty(), "{laid:?}");
            engine.engine_laid(&[(side, kept)], None, &[]);
            let router = Some(side.router);
            assert_eq!(
                profile.answered("10.2.0.5"),
                answered_by(2000, "10.0.0.0/8", "side0", router)
            );
            assert_eq!(
                profile.answered("172.20.9.9"),
                answered_by(2000, "172.20.0.0/16", "side0", router)
            );
            assert_eq!(profile.answered("9.9.9.9"), by_the_default());
            assert_eq!(profile.answered("192.168.1.20"), by_the_way_out_s_network());
            for address in ["10.2.0.5", "172.20.9.9", "9.9.9.9", "192.168.1.20"] {
                assert_eq!(engine.answered(address).link, WAY_OUT, "{address}");
            }
        },
    );
}

/// Verifies: REQ-NET-872, REQ-NET-874. Technique: scenario. Oracle:
/// observation. The study's difference (e), G3: two networks that are no
/// way out, `side0` asked first with `10.2.0.0/16`, `side1` after it with
/// the site's `10.2.0.0/24`. Under the profile's rules the first-asked
/// network's wider route takes the other's site; the own engine leaves that
/// wider route out whole (`outranks`: it overlaps a route of a table asked
/// later), and answers the site by `side1`. Inside the private ranges
/// alone: a global address is the way out's in both.
#[test]
fn of_two_networks_that_are_no_way_out_the_first_asked_one_s_wider_route_takes_the_other_s_site_under_the_profile_s_rules()
 {
    namespaced(
        "of_two_networks_that_are_no_way_out_the_first_asked_one_s_wider_route_takes_the_other_s_site_under_the_profile_s_rules",
        || {
            let sides = [PRIVATE_SIDE, SECOND_SIDE];
            let (mut profile, mut engine) = side_by_side(Routing::Engine, &sides, None);
            let first = through(&["10.2.0.0/16"], PRIVATE_SIDE.router);
            let second = through(&["10.2.0.0/24"], SECOND_SIDE.router);
            profile.lease_laid(Routing::Profile, (&PRIVATE_SIDE, 0), &first);
            profile.lease_laid(Routing::Profile, (&SECOND_SIDE, 1), &second);
            let kept = [
                (PRIVATE_SIDE, kept_by_the_policy(&PRIVATE_SIDE, &first)),
                (SECOND_SIDE, kept_by_the_policy(&SECOND_SIDE, &second)),
            ];
            let (_, wanted) = engine.engine_laid(&kept, None, &[]);
            assert!(
                !wanted
                    .routes
                    .iter()
                    .any(|route| route.destination == prefix("10.2.0.0/16")),
                "{wanted:?}"
            );
            assert_eq!(
                profile.answered("10.2.0.5"),
                answered_by(2000, "10.2.0.0/16", "side0", Some(PRIVATE_SIDE.router))
            );
            assert_eq!(
                engine.answered("10.2.0.5"),
                answered_by(2001, "10.2.0.0/24", "side1", Some(SECOND_SIDE.router))
            );
            assert_eq!(profile.answered("10.2.1.5").link, "side0");
            assert_eq!(engine.answered("10.2.1.5").link, WAY_OUT);
            for form in [&mut profile, &mut engine] {
                assert_eq!(form.answered("9.9.9.9").link, WAY_OUT);
            }
        },
    );
}

/// The way out's place in the tests of a machine with places (Q-272).
const PLACE: Place = Place {
    metric: 100,
    table: 1001,
};

/// Verifies: REQ-NET-872, REQ-NET-873. Technique: scenario. Oracle:
/// observation. The study's difference (f): on a machine with places, a
/// lease's route on a side network wider than a route of a place's table --
/// here `10.0.0.0/8` over the place's lease route `10.1.0.0/16` --, which
/// the own engine leaves out whole (`outranks`, decision 0137 section 6) and
/// the profile's rules, the side's blocks asked from 34,500 between the
/// places' marked rules and their tables whole, answer for every address of
/// it the place's table does not hold: `10.200.0.1` by the side network
/// under the profile's rules, by the place's default under the engine. What
/// the place's table holds, its own network and the narrower route, is
/// answered by the place in both, as are the side's private routes no place
/// overlaps.
#[test]
fn beside_places_a_side_route_wider_than_a_place_s_route_is_answered_by_the_profile_s_rules_and_left_out_by_the_engine()
 {
    namespaced(
        "beside_places_a_side_route_wider_than_a_place_s_route_is_answered_by_the_profile_s_rules_and_left_out_by_the_engine",
        || {
            let side = PRIVATE_SIDE;
            let (mut profile, mut engine) = side_by_side(Routing::Engine, &[side], Some(PLACE));
            let placed = prefix("10.1.0.0/16");
            let via = Some(IpAddr::V4(WAY_OUT_ROUTER));
            profile
                .add((PLACE.table, PROFILE_METRIC), placed, WAY_OUT, via)
                .expect("the place's lease route in its table");
            let given = through(&["10.0.0.0/8", "192.168.0.0/16"], side.router);
            profile.lease_laid(Routing::Profile, (&side, 0), &given);
            let kept = kept_by_the_policy(&side, &given);
            assert_eq!(kept.len(), 2);
            let placed_route = [LeaseRoute {
                destination: placed,
                gateway: via,
            }];
            let (_, wanted) = engine.engine_laid(&[(side, kept)], Some(PLACE), &placed_route);
            assert!(
                !wanted
                    .routes
                    .iter()
                    .any(|route| route.destination == prefix("10.0.0.0/8"))
            );
            let router = Some(side.router);
            assert_eq!(
                profile.answered("10.200.0.1"),
                answered_by(2000, "10.0.0.0/8", "side0", router)
            );
            assert_eq!(
                engine.answered("10.200.0.1"),
                answered_by(PLACE.table, "0.0.0.0/0", WAY_OUT, Some(WAY_OUT_ROUTER))
            );
            for form in [&mut profile, &mut engine] {
                assert_eq!(
                    form.answered("10.1.0.5"),
                    answered_by(PLACE.table, "10.1.0.0/16", WAY_OUT, Some(WAY_OUT_ROUTER))
                );
                assert_eq!(form.answered("192.168.1.1").by(), (WAY_OUT, None));
                assert_eq!(
                    form.answered("192.168.7.7").by(),
                    ("side0", router.map(IpAddr::V4))
                );
                assert_eq!(form.answered("9.9.9.9").by(), by_the_default().by());
            }
        },
    );
}

/// Verifies: REQ-NET-872. Technique: boundary. Oracle: observation. A
/// difference the study's list misses, which the property leaves to the
/// link alone: inside the side network's own subnet, a lease's narrower
/// route -- here `172.20.0.128/25` through the side's router, which the
/// policy keeps, being private -- is answered through that router under the
/// profile's rules, the subnet's prefix being in the side's table, and on
/// the link under the own engine, whose `main` holds the subnet and is
/// asked first. Both by the side network.
#[test]
fn inside_its_own_subnet_a_side_network_s_narrower_lease_route_goes_through_its_router_in_the_profile_s_form_alone()
 {
    namespaced(
        "inside_its_own_subnet_a_side_network_s_narrower_lease_route_goes_through_its_router_in_the_profile_s_form_alone",
        || {
            let side = PRIVATE_SIDE;
            let (mut profile, mut engine) = side_by_side(Routing::Engine, &[side], None);
            let given = through(&["172.20.0.128/25"], side.router);
            profile.lease_laid(Routing::Profile, (&side, 0), &given);
            let kept = kept_by_the_policy(&side, &given);
            assert_eq!(kept.len(), 1);
            engine.engine_laid(&[(side, kept)], None, &[]);
            assert_eq!(
                profile.answered("172.20.0.200"),
                answered_by(2000, "172.20.0.128/25", "side0", Some(side.router))
            );
            assert_eq!(
                engine.answered("172.20.0.200"),
                answered_by(MAIN, "172.20.0.0/24", "side0", None)
            );
            assert_eq!(
                profile.answered("172.20.0.7"),
                answered_by(2000, "172.20.0.0/24", "side0", None)
            );
        },
    );
}

/// Verifies: REQ-NET-872, REQ-NET-873. Technique: boundary. Oracle:
/// observation. Under the profile's rules, each lease route alone: a route
/// at a private block's own length answers inside it, as does a host
/// route; `100.0.0.0/9` (wider than `100.64.0.0/10`), a /7 across 10/8's
/// edge, a /8 across 172.16/12's and a global /24 never answer, inside the
/// blocks or out; and the way out's own network and router stay the way
/// out's under a lease's `192.168.0.0/16`, by R0.
#[test]
fn under_the_profile_s_rules_a_lease_route_answers_only_wholly_inside_a_private_block() {
    namespaced(
        "under_the_profile_s_rules_a_lease_route_answers_only_wholly_inside_a_private_block",
        || {
            let side = PRIVATE_SIDE;
            let mut profile = fib_of(Routing::Profile, &[side], None);
            let router = Some(side.router);
            let inside = |route: &str| answered_by(2000, route, "side0", router);
            let cases = [
                ("10.0.0.0/8", "10.200.0.1", inside("10.0.0.0/8")),
                ("172.16.0.0/12", "172.31.0.1", inside("172.16.0.0/12")),
                ("192.168.0.0/16", "192.168.200.1", inside("192.168.0.0/16")),
                ("100.64.0.0/10", "100.100.0.1", inside("100.64.0.0/10")),
                ("10.9.9.9/32", "10.9.9.9", inside("10.9.9.9/32")),
                ("100.0.0.0/9", "100.100.0.1", by_the_default()),
                ("100.0.0.0/9", "100.20.0.1", by_the_default()),
                ("10.0.0.0/7", "10.1.0.1", by_the_default()),
                ("10.0.0.0/7", "11.1.0.1", by_the_default()),
                ("172.0.0.0/8", "172.16.5.5", by_the_default()),
                ("198.51.100.0/24", "198.51.100.7", by_the_default()),
                ("192.168.0.0/16", "192.168.1.20", by_the_way_out_s_network()),
                ("192.168.0.0/16", "192.168.1.1", by_the_way_out_s_network()),
            ];
            for (route, address, expected) in cases {
                let laid = profile.lease_laid(
                    Routing::Profile,
                    (&side, 0),
                    &through(&[route], side.router),
                );
                let found = profile.answered(address);
                profile.lift(laid);
                assert_eq!(found, expected, "{address} under {route}");
            }
        },
    );
}

/// Verifies: REQ-NET-873. Technique: scenario. Oracle: observation. The
/// breaker of R0, the study's F1: a lease's `192.168.1.0/25`, narrower than
/// the way out's network, leaves the way out's router the way out's while
/// R0 asks `main` first; with R0 taken away the block rule of
/// `192.168.0.0/16`, asked before `main`, answers the router by the side
/// network -- the way to the way out's router and resolver taken.
#[test]
fn without_r0_a_lease_route_takes_the_way_out_s_router() {
    namespaced(
        "without_r0_a_lease_route_takes_the_way_out_s_router",
        || {
            let side = PRIVATE_SIDE;
            let mut profile = fib_of(Routing::Profile, &[side], None);
            assert_eq!(profile.written.len(), 1, "R0 alone has no destination");
            let piece = through(&["192.168.1.0/25"], side.router);
            profile.lease_laid(Routing::Profile, (&side, 0), &piece);
            assert_eq!(profile.answered("192.168.1.1"), by_the_way_out_s_network());
            for r0 in std::mem::take(&mut profile.written) {
                profile
                    .writer
                    .apply(&Action::DeleteRule(r0))
                    .expect("R0 taken away");
            }
            assert_eq!(
                profile.answered("192.168.1.1"),
                answered_by(2000, "192.168.1.0/25", "side0", Some(side.router)),
                "F1"
            );
            assert_eq!(profile.answered("9.9.9.9"), by_the_default());
        },
    );
}

/// Verifies: REQ-NET-875. Technique: scenario. Oracle: observation. The
/// study's G1: a side network numbered from public space, its link's own
/// prefix in its table under the profile's form. Without the rule of its
/// written range its own neighbour and its DHCP server are answered by the
/// way out's default -- a renewal answered by unicast lost; with it, by the
/// side network on the link.
#[test]
fn a_side_network_numbered_from_public_space_reaches_its_own_subnet_by_its_range_s_rule_alone() {
    namespaced(
        "a_side_network_numbered_from_public_space_reaches_its_own_subnet_by_its_range_s_rule_alone",
        || {
            let unranged = SideNetwork {
                range: None,
                ..PUBLIC_SIDE
            };
            let mut profile = fib_of(Routing::Profile, &[unranged], None);
            for address in ["192.0.2.7", "192.0.2.1"] {
                assert_eq!(profile.answered(address), by_the_default(), "G1: {address}");
            }
            let ranged = learnt_routing(
                0,
                Learning::Aside {
                    range: PUBLIC_SIDE.written(),
                },
                false,
            )
            .expect("within the bound");
            let rule = ranged.private.last().expect("the range's rule");
            let destination = rule.destination.expect("its range");
            assert_eq!(destination, prefix("192.0.2.0/24"));
            ruled_to(
                rule.priority,
                destination,
                rule.table,
                Some(rule.suppress_prefix_length),
            );
            for address in ["192.0.2.7", "192.0.2.1"] {
                assert_eq!(
                    profile.answered(address),
                    answered_by(2000, "192.0.2.0/24", "side0", None),
                    "{address}"
                );
            }
            assert_eq!(profile.answered("192.0.3.1"), by_the_default());
        },
    );
}

/// The rules of `count` learnt networks that are no way out beyond the
/// first, as their profiles ask their (empty) tables: the cost of each
/// network's six rules for every lookup.
fn more_asides(fib: &mut Fib, count: usize) {
    for index in 1..count {
        let routing = learnt_routing(index, Learning::Aside { range: None }, false)
            .expect("within the bound");
        for rule in routing.private {
            match rule.destination {
                None => fib.rule(KernelRule {
                    family: Family::Ipv4,
                    priority: rule.priority,
                    table: rule.table,
                    mark: None,
                    suppress_prefix_length: Some(rule.suppress_prefix_length),
                    protocol: PROTOCOL,
                }),
                Some(to) => ruled_to(
                    rule.priority,
                    to,
                    rule.table,
                    Some(rule.suppress_prefix_length),
                ),
            }
        }
    }
}

/// `lookups` lookups of `address` in `fib`, each timed alone, in
/// nanoseconds.
fn timed_lookups(fib: &mut Fib, address: Ipv4Addr, lookups: usize) -> Vec<u128> {
    (0..lookups)
        .map(|_| {
            let began = Instant::now();
            fib.answer(address).expect("answered");
            began.elapsed().as_nanos()
        })
        .collect()
}

/// The first quartile, the median and the third quartile of `taken`.
fn quartiles(mut taken: Vec<u128>) -> [u128; 3] {
    taken.sort_unstable();
    let at = |share: usize| taken[(taken.len() - 1) * share / 4];
    [at(1), at(2), at(3)]
}

/// The first line of `/proc/cpuinfo` naming the processor's model, the
/// machine's fact a record names.
fn processor_model() -> String {
    std::fs::read_to_string("/proc/cpuinfo")
        .unwrap_or_default()
        .lines()
        .find_map(|line| line.strip_prefix("model name"))
        .map_or_else(
            || "unknown".to_owned(),
            |model| model.trim_start_matches([' ', '\t', ':']).to_owned(),
        )
}

/// Set where the measurement runs inside its namespace.
const MEASURED_INSIDE: &str = "ATOMOS_NETWORK_MANAGER_ASIDE_MEASURED_INSIDE";

/// What `name`, run again as root of a user and network namespace of its
/// own with `--ignored`, wrote: `inside` is what it runs there.
fn measured_in_a_namespace(name: &str, inside: fn()) -> String {
    if std::env::var_os(MEASURED_INSIDE).is_some() {
        inside();
        return String::new();
    }
    let out = atomos_testkit::run::command("timeout")
        .args(["90", "unshare", "--map-root-user", "--net"])
        .arg(std::env::current_exe().expect("the test's own binary"))
        .args([
            "--exact",
            name,
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(MEASURED_INSIDE, "1")
        .output()
        .expect("timeout and unshare are installed");
    let said = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(
        out.status.success(),
        "{said}{}",
        String::from_utf8_lossy(&out.stderr)
    );
    said
}

/// Verifies: REQ-NET-872. Technique: scenario. Oracle: observation. The
/// cost of the profile's rules: the median time of one `RTM_GETROUTE`
/// (with `RTM_F_FIB_MATCH`), asked and answered over route netlink, under
/// the profile's rules of one, eight and forty-four learnt networks that
/// are no way out -- six rules each, the first network's table holding the
/// study's hostile lease, the others' empty -- against develop's form,
/// every route in `main` and no rule: for a global address (every R0 asked
/// and passed), the way out's router (the first R0 answers), the site (the
/// first block rule answers) and a private address no lease route holds. A
/// measurement, no bound: printed as one record line each, with the kernel's
/// release and the processor's model.
#[test]
#[ignore = "a measurement: run it with --ignored when the profile's rules, their number per learnt network or the kernel change"]
fn a_route_lookup_under_the_profile_s_rules_is_measured_against_develop_s_form() {
    let said = measured_in_a_namespace(
        "a_route_lookup_under_the_profile_s_rules_is_measured_against_develop_s_form",
        || {
            let side = PRIVATE_SIDE;
            let hostile = through(&STUDY_HOSTILE, side.router);
            let mut develop = fib_of(Routing::Develop, &[side], None);
            develop.lease_laid(Routing::Develop, (&side, 0), &hostile);
            let mut forms = vec![("develop".to_owned(), develop)];
            for count in [1, 8, 44] {
                apart();
                let mut profile = fib_of(Routing::Profile, &[side], None);
                more_asides(&mut profile, count);
                profile.lease_laid(Routing::Profile, (&side, 0), &hostile);
                forms.push((format!("profile-{count}"), profile));
            }
            let kernel = std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default();
            let processor = processor_model();
            let asked = ["9.9.9.9", "192.168.1.1", "10.2.0.5", "172.31.0.1"];
            // The forms asked in turn, round after round, so that what
            // the machine does meanwhile falls on each alike; a round
            // unmeasured first.
            let mut taken: BTreeMap<(usize, &str), Vec<u128>> = BTreeMap::new();
            for round in 0..=10 {
                for (form, (_, fib)) in forms.iter_mut().enumerate() {
                    for address in asked {
                        let times = timed_lookups(fib, address.parse().expect("an address"), 2_000);
                        if round > 0 {
                            taken.entry((form, address)).or_default().extend(times);
                        }
                    }
                }
            }
            for ((form, address), times) in taken {
                let lookups = times.len();
                let [first, median, third] = quartiles(times);
                println!(
                    "record: route-lookup form={} destination={address} median_ns={median} quartiles_ns={first}-{third} lookups={lookups} kernel={} cpu=\"{processor}\"",
                    forms[form].0,
                    kernel.trim()
                );
            }
        },
    );
    // libtest writes a test's name before its first line, on that line.
    for record in said
        .lines()
        .filter_map(|line| line.find("record:").map(|at| &line[at..]))
    {
        println!("{record}");
    }
}
