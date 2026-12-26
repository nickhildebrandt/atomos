// SPDX-License-Identifier: Apache-2.0

//! Standing on the wires: a namespace for each, the card in it, an address as
//! the network gives one, routes to every other network through the machine,
//! and a listener.

use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use atomos_port::Port;
use atomos_test_world::claim::{Check, Claim};

use super::lookup::{a_card, found_by_card, looked_up};
use super::ssh::keys;
use super::world::{Beyond, timekept, zone};
use super::{
    ARRIVING, Address, CROSSING, Device, Prober, RUN, Side, Stand, arrival, as_argument, card,
    clock, itself, run,
};
use crate::answer::start;
use crate::asked::Service;

impl Prober {
    /// Stand on every wire: a namespace for each, the card in it, an address
    /// as the network gives one, routes to every other network through the
    /// machine, and a listener.
    pub(super) fn up(
        sides: Vec<Side>,
        claims: &[Claim],
        beyond: &Beyond,
        (clock, authority, provider, logins, hub): (&str, &str, &str, &str, &str),
        devices: Vec<Device>,
    ) -> Result<Self, String> {
        // In the directory the DHCP client's scripts were written to, as
        // what the prober was handed was read.
        let bound = PathBuf::from(RUN).join("bound");

        let mut prober = Self::unstood(sides);
        if !authority.is_empty() {
            let root = PathBuf::from(RUN).join("authority.pem");
            std::fs::write(&root, authority).map_err(|error| atomos_error::said(&error))?;
            prober.instance_root = Some(root);
        }
        prober.logins = keys(logins)?;
        let (served, joined) = arriving(&prober.sides);
        // The cards wired, the tagged first ([`wiring`]).
        for index in &wiring(&prober.sides, (&served, &joined)) {
            prober.wired(*index)?;
        }
        // The world's clock kept from now on, before the machine is let
        // boot and asks it: what the world's time servers serve.
        timekept(&beyond.clocks, clock::PROBER, (&run, "chronyc"))?;
        // The networks it runs or stands beside the machine on, and the
        // world behind them, whole before the machine is let boot: a machine
        // asks the world for its names, its clock and its threat feeds as
        // soon as it is online, and one that found nothing there backs off
        // -- its feeds' fetcher for a minute and more, its resolver from
        // the servers it was refused by -- past the time its claims are
        // given to settle (QA's effect lane at a64457ae: the world's DoT
        // answered 15 s after the router's lease, its first fetch failed,
        // a quarter-hour's fetch failed too before the world was up, and
        // the retry after it was due two minutes later).
        for index in served {
            prober.addressed(index, &bound)?;
        }
        prober.internet()?;
        // The world's pages before its resolvers: a name the world answers
        // is one whose server was started first (stage 3 at 758cedc9).
        prober.paged(&beyond.pages, clock)?;
        prober.worldly(&beyond.resolvers, clock)?;
        prober.clocked(&beyond.clocks, clock)?;
        prober.provide(provider, clock)?;
        println!("TESTD probing: on every wire, waiting for the machine");
        // Then the networks it is a client on, which wait for the machine.
        for index in joined {
            prober.addressed(index, &bound)?;
        }
        prober.hubbed(hub, &super::hub::on_the_prober())?;
        // The machine found where another machine of the project runs the
        // network, once the world it asks as it boots is there: a machine
        // that finds no world is one whose own claims fail before it is
        // found.
        prober.found();
        prober.taken();
        prober.joining(devices, &beyond.tunnels)?;
        prober.routed()?;
        prober.listening(claims)?;
        prober.narrowed = narrowed(claims);
        Ok(prober)
    }

    /// A prober on `sides` that stands on none of them yet: nothing found,
    /// started or joined, no root of the instance's and no account's key,
    /// and standing for no provider of the domain until it is handed one
    /// ([`Self::provide`]).
    fn unstood(sides: Vec<Side>) -> Self {
        Self {
            sides,
            targets: BTreeMap::new(),
            others: BTreeMap::new(),
            own: BTreeMap::new(),
            leased: BTreeMap::new(),
            settled: std::sync::Mutex::default(),
            narrowed: BTreeMap::new(),
            absent: BTreeMap::new(),
            running: Vec::new(),
            served: Vec::new(),
            instance_root: None,
            joined: Ok(Vec::new()),
            provided: Err(
                "the test was handed no provider of the domain: `atomos test` stands for the one \
                 the machine's world names"
                    .to_owned(),
            ),
            logins: BTreeMap::new(),
        }
    }

    /// The card in its namespace, up.
    fn wired(&self, index: usize) -> Result<(), String> {
        let side = &self.sides[index];
        let namespace = side.namespace.as_str();
        let wire = side
            .wire
            .as_ref()
            .ok_or("a network stood on through a tunnel has no card to wire")?;
        let mut device = card(&wire.mac)?;
        run(&["ip", "netns", "add", namespace])?;
        if let (true, Some(vlan)) = (wire.tagged, side.network.vlan) {
            run(&["ip", "link", "set", &device, "up"])?;
            let tagged = format!("vlan{vlan}");
            run(&[
                "ip",
                "link",
                "add",
                "link",
                &device,
                "name",
                &tagged,
                "type",
                "vlan",
                "id",
                &vlan.to_string(),
            ])?;
            device = tagged;
        }
        run(&["ip", "link", "set", &device, "netns", namespace])?;
        run(&[
            "ip", "-n", namespace, "link", "set", &device, "name", "wire",
        ])?;
        run(&["ip", "-n", namespace, "link", "set", "lo", "up"])?;
        run(&["ip", "-n", namespace, "link", "set", "wire", "up"])?;
        Ok(())
    }

    /// The world beyond the provider the machine dials, on `namespace`'s
    /// wire: the prober `own`, the machine `target` on the provider's far
    /// side, and the name server the provider hands out answering as the
    /// world does.
    fn beyond(
        &mut self,
        namespace: &str,
        name: String,
        own: Ipv4Addr,
        target: Ipv4Addr,
    ) -> Result<(), String> {
        run(&[
            "ip",
            "-n",
            namespace,
            "addr",
            "add",
            &format!("{own}/24"),
            "dev",
            "wire",
        ])?;
        self.serving(
            Service::Dns,
            &[
                "ip",
                "netns",
                "exec",
                namespace,
                &as_argument(&itself()?)?,
                "serve-dns",
                &own.to_string(),
                &zone(),
            ],
        )?;
        self.own.insert(name.clone(), own);
        self.targets.insert(name, target);
        Ok(())
    }

    /// An address on the wire, as the network gives one.
    fn addressed(&mut self, index: usize, bound: &Path) -> Result<(), String> {
        let side = self.sides[index].clone();
        let namespace = side.namespace.as_str();
        let name = side.network.name.clone();
        match side.stand {
            // A device's side is stood on once the tunnel is made.
            Stand::Not(_) | Stand::Peer => {}
            Stand::Beside { own } => {
                if let Address::Static { prefix, .. } = side.network.address {
                    run(&[
                        "ip",
                        "-n",
                        namespace,
                        "addr",
                        "add",
                        &format!("{own}/{prefix}"),
                        "dev",
                        "wire",
                    ])?;
                }
                self.own.insert(name.clone(), own);
                self.targets
                    .extend(side.target().map(|target| (name, target)));
            }
            Stand::Server {
                own,
                target,
                prefix,
            } => self.serve(namespace, name, (own, target, prefix))?,
            Stand::Beyond { own, target } => self.beyond(namespace, name, own, target)?,
            Stand::Client => {
                self.lease(namespace, &name, bound)?;
                self.targets
                    .extend(side.target().map(|target| (name, target)));
            }
            // Found once the world is there ([`Self::found`]).
            Stand::Leased => {
                self.lease(namespace, &name, bound)?;
            }
        }
        Ok(())
    }

    /// The machine under test on each network another machine of the
    /// project runs and handed the prober an address on: by its name, as a
    /// client of the network asks the network's resolver for it -- under
    /// the domain the network named with the address -- or, for a class's
    /// device, by its card; and another device of its class beside it.
    fn found(&mut self) {
        for side in self.sides.clone() {
            let Stand::Leased = side.stand else {
                continue;
            };
            let name = side.network.name;
            let (Some(lease), Some(named)) = (self.leased.get(&name), &side.named) else {
                continue;
            };
            let found = if a_card(named) {
                found_by_card(&side.namespace, named)
            } else {
                looked_up(&side.namespace, &lease.qualified(named))
            };
            let Some(target) = found else {
                continue;
            };
            if let Some(other) = side
                .another
                .as_deref()
                .and_then(|another| found_by_card(&side.namespace, another))
            {
                self.others.insert(name.clone(), other);
            }
            self.targets.insert(name, target);
        }
    }

    /// Wait until the machine is there on every network it is asked on --
    /// or until it has had long enough, and what is asked of it there fails
    /// saying it is not there ([`arrival`]): on a network the prober runs,
    /// once it has taken the address it is handed; beside it, at its fixed
    /// address, once it answers for that address on the wire.
    ///
    /// Beyond a provider, the machine's session is up when anything arrives:
    /// the provider puts nothing on the world's wire until the session
    /// carries something, and a machine asks the world for a name or the
    /// time within seconds of being on it.
    ///
    /// [`arrival`]: super::arrival
    fn taken(&mut self) {
        let (sides, targets) = (&self.sides, &self.targets);
        let absent = arrival::waited(
            sides.iter().map(|side| {
                (
                    side.network.name.as_str(),
                    targets.get(&side.network.name).copied(),
                )
            }),
            |network| {
                sides
                    .iter()
                    .filter(|side| side.network.name == network)
                    .all(|side| arrival::arrived(side, targets.get(network).copied()))
            },
            &crate::settling::Monotonic,
            ARRIVING,
        );
        self.absent = absent;
    }

    /// From every namespace, every other network through the machine.
    fn routed(&self) -> Result<(), String> {
        for (namespace, subnet, via) in self.routes() {
            // Replaced rather than added: a lease may have put a route there
            // already.
            let via = via.to_string();
            run(&[
                "ip", "-n", namespace, "route", "replace", &subnet, "via", &via,
            ])?;
        }
        Ok(())
    }

    /// The routes [`Self::routed`] lays: in the namespace of each network
    /// the machine has an address on, every other network whose addresses
    /// are known, through that address -- but from one way out to another,
    /// which the internet joins and not the machine on one of them
    /// ([`Self::internet`]). Each the namespace, the network's addresses
    /// and the machine's address it goes through.
    fn routes(&self) -> Vec<(&str, String, Ipv4Addr)> {
        let mut routes = Vec::new();
        for side in &self.sides {
            let Some(via) = self.targets.get(&side.network.name).copied() else {
                continue;
            };
            for other in &self.sides {
                if other.namespace == side.namespace
                    || (side.network.way_out() && other.network.way_out())
                {
                    continue;
                }
                routes.extend(
                    other
                        .subnet()
                        .map(|subnet| (side.namespace.as_str(), subnet, via)),
                );
            }
        }
        routes
    }

    /// A listener in every namespace: on the crossing port, and on every
    /// port a route forwards to its network.
    fn listening(&mut self, claims: &[Claim]) -> Result<(), String> {
        for (namespace, own, ports) in self.listeners(claims) {
            let mut listener = vec![
                "ip".to_owned(),
                "netns".to_owned(),
                "exec".to_owned(),
                namespace,
                as_argument(&itself()?)?,
                "listen".to_owned(),
                own.to_string(),
            ];
            listener.extend(ports.iter().map(|port| port.written()));
            let listener: Vec<&str> = listener.iter().map(String::as_str).collect();
            self.running.push(start(&listener)?);
        }
        // A listener that is not listening yet is a route that looks closed.
        std::thread::sleep(Duration::from_secs(1));
        Ok(())
    }

    /// The listener [`Self::listening`] starts in each namespace where the
    /// prober has an address of its own: the namespace, that address, and
    /// the ports -- the crossing port, then every port a route forwards to
    /// its network, each once, in the claims' order.
    fn listeners(&self, claims: &[Claim]) -> Vec<(String, Ipv4Addr, Vec<Port>)> {
        let mut listeners = Vec::new();
        for side in &self.sides {
            let Some(own) = self.own.get(&side.network.name).copied() else {
                continue;
            };
            let mut ports = vec![CROSSING];
            for (_, to, port) in forwarded(claims) {
                if to == side.network.name && !ports.contains(&port) {
                    ports.push(port);
                }
            }
            listeners.push((side.namespace.clone(), own, ports));
        }
        listeners
    }
}

/// The order the cards of the sides `served` and `joined` are wired in:
/// those turns' order, but every side whose network its wire carries
/// tagged first -- a card a network arrives on untagged moves into that
/// network's namespace, and the other networks of its wire are made on it
/// while it is still where every card starts.
fn wiring(sides: &[Side], (served, joined): (&[usize], &[usize])) -> Vec<usize> {
    let mut wiring: Vec<usize> = served.iter().chain(joined).copied().collect();
    wiring.sort_by_key(|index| sides[*index].wire.as_ref().is_none_or(|wire| !wire.tagged));
    wiring
}

/// The sides the prober stands on, by their index, in the two turns it takes
/// them: those it serves or stands on beside the machine -- addressed before
/// the machine is let boot, with the world behind them -- and those it is a
/// client on, whose address waits for the machine. A side stood on through a
/// tunnel, or as a peer, is in neither: it is stood on once the tunnel is
/// made.
fn arriving(sides: &[Side]) -> (Vec<usize>, Vec<usize>) {
    let (mut served, mut joined) = (Vec::new(), Vec::new());
    for (index, side) in sides.iter().enumerate() {
        match side.stand {
            Stand::Server { .. } | Stand::Beside { .. } | Stand::Beyond { .. } => {
                served.push(index);
            }
            Stand::Client | Stand::Leased => joined.push(index),
            Stand::Not(_) | Stand::Peer => {}
        }
    }
    (served, joined)
}

/// The first port each crossing the claims name is let through on, by its two
/// networks: the port a route narrowed to ports is crossed on.
fn narrowed(claims: &[Claim]) -> BTreeMap<(String, String), Port> {
    let mut out = BTreeMap::new();
    for (from, to, port) in forwarded(claims) {
        out.entry((from.to_owned(), to.to_owned())).or_insert(port);
    }
    out
}

/// Each port a route forwards, as the claims say it: the two networks, and
/// the port.
fn forwarded(claims: &[Claim]) -> impl Iterator<Item = (&str, &str, Port)> {
    claims.iter().filter_map(|claim| match &claim.check {
        Check::ForwardsPort { from, to, port } => Some((from.as_str(), to.as_str(), *port)),
        _ => None,
    })
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use atomos_port::Port;
    use atomos_test_world::claim::Claim;

    use super::super::tests::standing;
    use super::super::{Address, Internet, Network, Prober, Side, Stand, Wire};
    use super::wiring;

    #[test]
    fn the_machine_is_looked_for_only_where_the_network_handed_the_prober_a_lease() {
        // Where another machine runs the network, the machine under test is
        // looked for once the world is up -- by its name under the network's
        // domain, or a class's device by its card -- and only where the
        // prober took a lease: here no wire is up, so neither is found, and
        // nothing is said found.
        use super::super::dhcp::Lease;
        use super::super::layout::{networks, plan, provided};
        use super::super::tests::{ROUTER, standing};
        use super::super::{Stand, Wire};

        let wire = |network: &str| Wire {
            network: network.to_owned(),
            mac: "52:54:00:00:00:01".to_owned(),
            tagged: false,
        };
        for handed in [
            "uplink\trouter\n",
            "uplink\t52:54:00:7a:10:02\t52:54:00:7a:10:03\n",
        ] {
            let sides = plan(
                &networks(ROUTER).expect("read"),
                &[wire("uplink"), wire("private")],
                &provided(handed).expect("read"),
            )
            .expect("planned");
            assert_eq!(sides[0].stand, Stand::Leased);
            let mut prober = standing(sides);
            prober.found();
            assert!(prober.targets.is_empty(), "{handed}");
            prober.leased.insert(
                "uplink".to_owned(),
                Lease {
                    server: None,
                    domain: Some("lan.example.org".to_owned()),
                },
            );
            prober.found();
            assert!(
                prober.targets.is_empty() && prober.others.is_empty(),
                "{handed}"
            );
        }
    }

    #[test]
    fn a_machine_there_on_every_network_at_once_is_said_absent_on_none() {
        // Where another machine runs each network, the prober waits for
        // nothing of its own: the machine is there on each at once, and what
        // was said absent before is said no longer.
        use super::super::layout::{networks, plan, provided};
        use super::super::tests::{ROUTER, standing};
        use super::super::{Stand, Wire};

        let wire = |network: &str| Wire {
            network: network.to_owned(),
            mac: "52:54:00:00:00:01".to_owned(),
            tagged: false,
        };
        let mut sides = plan(
            &networks(ROUTER).expect("read"),
            &[wire("uplink"), wire("private")],
            &provided("uplink\trouter\n").expect("read"),
        )
        .expect("planned");
        for side in &mut sides {
            side.stand = Stand::Leased;
        }
        let mut prober = standing(sides);
        prober.targets.insert(
            "uplink".to_owned(),
            "10.9.0.20".parse().expect("an address"),
        );
        prober
            .absent
            .insert("private".to_owned(), "not there before".to_owned());
        prober.taken();
        assert!(prober.absent.is_empty(), "{:?}", prober.absent);
    }

    #[test]
    fn the_networks_the_prober_serves_stand_before_the_machine_boots_and_the_rest_after() {
        // What the prober serves, stands beside the machine on or stands
        // beyond its provider on is addressed first, with the world behind
        // it, before the machine is let boot; what it takes a lease on, from
        // the machine or from another machine of the project, after; a side
        // of a tunnel's, or not stood on, in neither turn.
        use super::super::layout::{networks, plan, provided};
        use super::super::tests::ROUTER;
        use super::super::{Stand, Wire};

        let wire = |network: &str| Wire {
            network: network.to_owned(),
            mac: "52:54:00:00:00:01".to_owned(),
            tagged: false,
        };
        let planned = plan(
            &networks(ROUTER).expect("read"),
            &[wire("uplink"), wire("private")],
            &provided("").expect("read"),
        )
        .expect("planned");
        let address = |text: &str| text.parse().expect("an address");
        let stands = [
            Stand::Client,
            Stand::Server {
                own: address("10.9.0.1"),
                target: address("10.9.0.20"),
                prefix: 24,
            },
            Stand::Peer,
            Stand::Leased,
            Stand::Beside {
                own: address("10.9.1.2"),
            },
            Stand::Not("no wire"),
            Stand::Beyond {
                own: address("10.9.2.1"),
                target: address("10.9.2.20"),
            },
        ];
        let sides: Vec<_> = stands
            .into_iter()
            .map(|stand| {
                let mut side = planned[0].clone();
                side.stand = stand;
                side
            })
            .collect();
        assert_eq!(super::arriving(&sides), (vec![1, 4, 6], vec![0, 3]));
        assert_eq!(super::arriving(&[]), (vec![], vec![]));
    }

    fn claim(kind: &str, fields: &[&str]) -> Claim {
        crate::tests::claimed(&format!("firewall:{kind}"), kind, fields)
    }

    #[test]
    fn a_route_narrowed_to_ports_is_crossed_on_the_first_its_claims_name() {
        let narrowed = super::narrowed(&[
            claim("forwards-port", &["lan", "wan", "tcp/443"]),
            claim("forwards-port", &["lan", "wan", "tcp/22"]),
            claim("routes", &["lan", "dmz"]),
            claim("forwards-port", &["dmz", "lan", "udp/53"]),
        ]);
        // Technique: equivalence partitioning -- two crossings of one pair,
        // a route, a crossing of another pair; oracle: the first port each
        // pair's claims name, in the claims' order. A crossing with no port
        // or more fields is no claim at all: its line is not read.
        assert_eq!(
            narrowed.into_iter().collect::<Vec<_>>(),
            [
                (("dmz".to_owned(), "lan".to_owned()), Port::udp(53)),
                (("lan".to_owned(), "wan".to_owned()), Port::tcp(443)),
            ],
            "the first port each crossing names; nothing for a route"
        );
    }

    fn address(text: &str) -> Ipv4Addr {
        text.parse().expect("an address")
    }

    /// Technique: partition -- a side the prober does not stand on, a
    /// device's side, and one beside the machine on a network that hands
    /// addresses. Oracle: specification -- `addressed` runs nothing for the
    /// first two and records nothing; for the third it records the
    /// prober's own address and, as `Side::target` says of a network the
    /// machine is not addressed on statically, no target.
    ///
    /// The prober's address on a wire is its own where it stands beside
    /// the machine, and nothing is asked of a side it does not stand on.
    #[test]
    fn a_side_is_addressed_by_how_the_prober_stands_on_it() {
        let own = address("10.0.0.9");
        let mut prober = standing(vec![
            side(
                "off",
                (Stand::Not("not cabled"), Address::Dhcp),
                Internet::None,
                None,
            ),
            side("vpn", (Stand::Peer, Address::Dhcp), Internet::None, None),
            side(
                "lan",
                (Stand::Beside { own }, Address::Dhcp),
                Internet::None,
                Some(false),
            ),
        ]);
        let bound = std::path::Path::new("/nonexistent/bound");
        for index in 0..3 {
            assert_eq!(prober.addressed(index, bound), Ok(()));
        }
        assert_eq!(
            prober.own,
            std::collections::BTreeMap::from([("lan".to_owned(), own)])
        );
        assert!(prober.targets.is_empty());
    }

    /// The prober's side of the network `name`, stood on as `stand`, the
    /// machine addressed there as `addressed`, the internet to it as
    /// `internet`, and on a card that carries it tagged or not -- or on none.
    fn side(
        name: &str,
        (stand, addressed): (Stand, Address),
        internet: Internet,
        tagged: Option<bool>,
    ) -> Side {
        Side {
            network: Network {
                name: name.to_owned(),
                provider: false,
                address: addressed,
                vlan: Some(10),
                internet,
                range: None,
                subnet: None,
            },
            wire: tagged.map(|tagged| Wire {
                network: name.to_owned(),
                mac: "52:54:00:00:00:01".to_owned(),
                tagged,
            }),
            namespace: format!("ns-{name}"),
            stand,
            named: None,
            another: None,
        }
    }

    /// Technique: partition. Oracle: specification.
    ///
    /// The prober wires every card before it stands anywhere, a network its wire carries tagged
    /// before the one it carries untagged, which takes the card into its namespace.
    ///
    /// The cases: tagged, untagged, no card (a tunnel's side) -- in both turns.
    ///
    /// Decided by: the order `up` states, and a stable order among equals (the turns' own).
    #[test]
    fn the_networks_a_wire_carries_tagged_are_wired_before_the_untagged_one() {
        let on = |name: &str, tagged: Option<bool>| {
            side(name, (Stand::Client, Address::Dhcp), Internet::None, tagged)
        };
        let sides = [
            on("lan", Some(false)),
            on("voice", Some(true)),
            on("guests", Some(true)),
            on("tunnel", None),
            on("office", Some(false)),
        ];
        assert_eq!(wiring(&sides, (&[0, 1], &[4, 2, 3])), [1, 2, 0, 4, 3]);
        assert_eq!(wiring(&sides, (&[], &[])), Vec::<usize>::new());
    }

    /// Five networks: one the prober serves, the internet behind it; one
    /// it hands the machine an address on, the internet reaching in; one
    /// beyond a provider the machine dials; one the machine hands it an
    /// address on; one it stands beside the machine's static address on.
    fn five() -> Prober {
        let static_ = |text: &str, prefix| Address::Static {
            address: address(text),
            prefix,
        };
        let mut prober = standing(vec![
            side(
                "lan",
                (
                    Stand::Server {
                        own: address("192.168.10.1"),
                        target: address("192.168.10.20"),
                        prefix: 24,
                    },
                    Address::Dhcp,
                ),
                Internet::None,
                Some(false),
            ),
            side(
                "wan",
                (
                    Stand::Server {
                        own: address("198.18.0.1"),
                        target: address("198.18.0.10"),
                        prefix: 24,
                    },
                    Address::Dhcp,
                ),
                Internet::Exposed,
                Some(false),
            ),
            side(
                "isp",
                (
                    Stand::Beyond {
                        own: address("203.0.113.254"),
                        target: address("203.0.113.2"),
                    },
                    Address::Pppoe,
                ),
                Internet::Outbound,
                Some(false),
            ),
            side(
                "office",
                (Stand::Client, Address::Dhcp),
                Internet::None,
                Some(false),
            ),
            side(
                "dmz",
                (
                    Stand::Beside {
                        own: address("172.16.0.2"),
                    },
                    static_("172.16.0.5", 28),
                ),
                Internet::None,
                Some(true),
            ),
        ]);
        for (network, target) in [
            ("lan", "192.168.10.20"),
            ("wan", "198.18.0.10"),
            ("isp", "203.0.113.2"),
            ("dmz", "172.16.0.5"),
        ] {
            prober.targets.insert(network.to_owned(), address(target));
        }
        prober
    }

    /// Technique: partition. Oracle: specification.
    ///
    /// From every namespace, every other network is reached through the machine, at its address
    /// on the namespace's network -- but two ways out are joined by the internet, not by the
    /// machine (Q-330).
    ///
    /// The cases: of the stands (served, beyond a provider, a client whose address is unknown,
    /// beside a static one) and of the pairs (way out to way out, way out to inward, inward to
    /// inward).
    ///
    /// Decided by: `routed`'s rule, each network's addresses as its stand gives them.
    #[test]
    fn every_other_network_is_routed_through_the_machine_but_from_one_way_out_to_another() {
        let prober = five();
        let routes: Vec<(&str, String, Ipv4Addr)> = prober.routes();
        let route = |namespace: &'static str, subnet: &str, via: &str| {
            (namespace, subnet.to_owned(), address(via))
        };
        assert_eq!(
            routes,
            [
                route("ns-lan", "198.18.0.0/24", "192.168.10.20"),
                route("ns-lan", "203.0.113.0/24", "192.168.10.20"),
                route("ns-lan", "172.16.0.0/28", "192.168.10.20"),
                route("ns-wan", "192.168.10.0/24", "198.18.0.10"),
                route("ns-wan", "172.16.0.0/28", "198.18.0.10"),
                route("ns-isp", "192.168.10.0/24", "203.0.113.2"),
                route("ns-isp", "172.16.0.0/28", "203.0.113.2"),
                route("ns-dmz", "192.168.10.0/24", "172.16.0.5"),
                route("ns-dmz", "198.18.0.0/24", "172.16.0.5"),
                route("ns-dmz", "203.0.113.0/24", "172.16.0.5"),
            ]
        );
        assert_eq!(
            standing(Vec::new()).routes(),
            Vec::<(&str, String, Ipv4Addr)>::new()
        );
    }

    /// Technique: partition. Oracle: specification.
    ///
    /// A listener stands in every namespace the prober has an address of its own in, on the
    /// crossing port and on each port a route forwards to its network, so that a route that is
    /// open is seen open.
    ///
    /// The cases: a network with forwarded ports (twice the same, and the crossing port named
    /// again), one with none, one without an address of the prober's; a route's claim beside
    /// them.
    ///
    /// Decided by: `listening`'s rule, each port once in the claims' order.
    #[test]
    fn a_listener_answers_on_the_crossing_port_and_each_port_forwarded_to_its_network() {
        let mut prober = five();
        prober.own.insert("lan".to_owned(), address("192.168.10.1"));
        prober.own.insert("wan".to_owned(), address("198.18.0.1"));
        let claims = [
            claim("forwards-port", &["wan", "lan", "tcp/443"]),
            claim("forwards-port", &["dmz", "lan", "tcp/443"]),
            claim("routes", &["lan", "dmz"]),
            claim("forwards-port", &["wan", "lan", "udp/53"]),
            claim("forwards-port", &["lan", "wan", "tcp/7"]),
        ];
        assert_eq!(
            prober.listeners(&claims),
            [
                (
                    "ns-lan".to_owned(),
                    address("192.168.10.1"),
                    vec![Port::tcp(7), Port::tcp(443), Port::udp(53)]
                ),
                (
                    "ns-wan".to_owned(),
                    address("198.18.0.1"),
                    vec![Port::tcp(7)]
                ),
            ]
        );
    }

    /// Technique: state-transition. Oracle: specification.
    ///
    /// Before it stands anywhere the prober has found, started and joined nothing, and stands
    /// for no provider of the domain until it is handed one (Q-135): a claim about the provider
    /// fails saying so.
    ///
    /// The cases: the initial one.
    ///
    /// Decided by: the provider's claim's reason, as `atomos test` stands for the provider the
    /// world names.
    #[test]
    fn a_prober_that_stands_nowhere_yet_has_found_nothing_and_stands_for_no_provider() {
        let sides = vec![side(
            "lan",
            (Stand::Client, Address::Dhcp),
            Internet::None,
            Some(false),
        )];
        let prober = Prober::unstood(sides.clone());
        assert_eq!(prober.sides, sides);
        assert!(
            prober.targets.is_empty()
                && prober.others.is_empty()
                && prober.own.is_empty()
                && prober.leased.is_empty()
                && prober.narrowed.is_empty()
                && prober.absent.is_empty()
                && prober.running.is_empty()
                && prober.served.is_empty()
                && prober.logins.is_empty()
        );
        assert_eq!(prober.instance_root, None);
        assert!(prober.joined.as_ref().is_ok_and(Vec::is_empty));
        assert_eq!(
            prober.provided,
            Err(
                "the test was handed no provider of the domain: `atomos test` stands for the \
                 one the machine's world names"
                    .to_owned()
            )
        );
    }
}
