// SPDX-License-Identifier: Apache-2.0

//! Standing on the wires: a namespace for each, the card in it, an address as
//! the network gives one, routes to every other network through the machine,
//! and a listener.

use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::time::Duration;

use atomos_port::Port;
use atomos_test_world::claim::{Check, Claim};

use super::clock::Keeping;
use super::lookup::{a_card, found_by_card, looked_up};
use super::ssh::keys;
use super::world::{Beyond, timekept, zone};
use super::{
    ARRIVING, Address, CROSSING, Device, Prober, RUN, Side, Stand, arrival, card, itself, run,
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
        (clock, authority, provider, logins): (&str, &str, &str, &str),
        devices: Vec<Device>,
    ) -> Result<Self, String> {
        let mut prober = Self {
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
        };
        if !authority.is_empty() {
            let root = PathBuf::from(RUN).join("authority.pem");
            std::fs::write(&root, authority).map_err(|error| atomos_error::said(&error))?;
            prober.instance_root = Some(root);
        }
        prober.logins = keys(logins)?;
        let (served, joined) = arriving(&prober.sides);
        // The tagged first: a card a network arrives on untagged moves into
        // that network's namespace, and the other networks of its wire are
        // made on it while it is still where every card starts.
        let mut wiring: Vec<usize> = served.iter().chain(&joined).copied().collect();
        wiring.sort_by_key(|index| {
            prober.sides[*index]
                .wire
                .as_ref()
                .is_none_or(|wire| !wire.tagged)
        });
        for index in &wiring {
            prober.wired(*index)?;
        }
        // The world's clock kept from now on, before the machine is let
        // boot and asks it: what the world's time servers serve.
        timekept(&beyond.clocks, &Keeping::prober_ahead(beyond.offset), &run)?;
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
            prober.addressed(index)?;
        }
        prober.internet()?;
        // The world's pages before its resolvers: a name the world answers
        // is one whose server was started first (stage 3 at 758cedc9).
        prober.paged(&beyond.pages, clock)?;
        prober.worldly(&beyond.resolvers, clock)?;
        prober.clocked(&beyond.clocks, clock)?;
        prober.provide(provider, clock)?;
        crate::said::line("TESTD probing: on every wire, waiting for the machine");
        // Then the networks it is a client on, which wait for the machine.
        for index in joined {
            prober.addressed(index)?;
        }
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
                &itself()?,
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
    fn addressed(&mut self, index: usize) -> Result<(), String> {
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
                self.lease(namespace, &name)?;
                self.targets
                    .extend(side.target().map(|target| (name, target)));
            }
            // Found once the world is there ([`Self::found`]).
            Stand::Leased => {
                self.lease(namespace, &name)?;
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
            &atomos_monotonic::Monotonic,
            ARRIVING,
        );
        self.absent = absent;
    }

    /// From every namespace, every other network through the machine.
    fn routed(&self) -> Result<(), String> {
        for side in &self.sides {
            let Some(via) = self.targets.get(&side.network.name) else {
                continue;
            };
            for other in &self.sides {
                // Two ways out are joined by the internet, not by the
                // machine on one of them ([`Self::internet`]).
                if other.namespace == side.namespace
                    || (side.network.way_out() && other.network.way_out())
                {
                    continue;
                }
                if let Some(subnet) = other.subnet() {
                    // Replaced rather than added: a lease may have put a
                    // route there already.
                    run(&[
                        "ip",
                        "-n",
                        &side.namespace,
                        "route",
                        "replace",
                        &subnet,
                        "via",
                        &via.to_string(),
                    ])?;
                }
            }
        }
        Ok(())
    }

    /// A listener in every namespace where the prober has an address
    /// ([`listener`]).
    fn listening(&mut self, claims: &[Claim]) -> Result<(), String> {
        let itself = itself()?;
        for side in self.sides.clone() {
            let Some(own) = self.own.get(&side.network.name).copied() else {
                continue;
            };
            let listener = listener(&side, own, claims, &itself);
            let listener: Vec<&str> = listener.iter().map(String::as_str).collect();
            self.running.push(start(&listener)?);
        }
        // A listener that is not listening yet is a route that looks closed.
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/polls.tsv): a poll of the listeners' readiness, by one fixed pause; the event would be \
                      each listener's word that it listens, or the kernel accepting a connection \
                      to each of its ports"
        )]
        std::thread::sleep(Duration::from_secs(1));
        Ok(())
    }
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

/// What runs `side`'s listener, `itself` in the side's namespace at `own`,
/// the prober's address there: on the crossing port, on every port a route
/// forwards to its network, and -- where a claim asks what the machine holds
/// of a link's neighbours -- the LLDP agent on its card, which tells the
/// network's name ([`super::announcing`]).
fn listener(side: &Side, own: Ipv4Addr, claims: &[Claim], itself: &str) -> Vec<String> {
    let mut ports = vec![CROSSING.written()];
    for (_, to, port) in forwarded(claims) {
        let written = port.written();
        if to == side.network.name && !ports.contains(&written) {
            ports.push(written);
        }
    }
    if claims
        .iter()
        .any(|claim| matches!(claim.check, Check::NeighbourTold { .. }))
    {
        ports.push(format!("{}{}", super::announcing::WORD, side.network.name));
    }
    let mut listener: Vec<String> = [
        "ip",
        "netns",
        "exec",
        side.namespace.as_str(),
        itself,
        "listen",
    ]
    .map(str::to_owned)
    .to_vec();
    listener.push(own.to_string());
    listener.extend(ports);
    listener
}

/// The first port each crossing the claims name is let through on, by its two
/// networks: the port a route narrowed to ports is crossed on.
pub(super) fn narrowed(claims: &[Claim]) -> BTreeMap<(String, String), Port> {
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
    use atomos_port::Port;
    use atomos_test_world::claim::Claim;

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
    fn a_side_s_listener_answers_its_ports_and_tells_its_network_where_neighbours_are_asked() {
        // Requirement: REQ-NET-809's claims (roadmap M21.6). Technique:
        // partition -- a route forwarded to the side's network and to
        // another, a port named twice, no neighbour asked and one asked.
        // Oracle: docs/boot/testd.md's `listen` and its `lldp/<network>`.
        use super::super::layout::{networks, plan, provided};
        use super::super::tests::ROUTER;
        use super::super::{CROSSING, Wire};

        let side = plan(
            &networks(ROUTER).expect("read"),
            &[Wire {
                network: "private".to_owned(),
                mac: "52:54:00:00:00:01".to_owned(),
                tagged: false,
            }],
            &provided("").expect("read"),
        )
        .expect("planned")
        .into_iter()
        .find(|side| side.network.name == "private")
        .expect("the side");
        let own = "10.9.0.1".parse().expect("an address");
        let mut claims = vec![
            claim("forwards-port", &["uplink", "private", "tcp/443"]),
            claim("forwards-port", &["uplink", "private", "tcp/443"]),
            claim("forwards-port", &["uplink", "dmz", "tcp/22"]),
        ];
        // A forwarded port that is no port is no claim at all: the reader
        // refuses its line, and no listener is asked to listen on it.
        assert!(
            crate::tests::read(
                "firewall:forwards-port",
                "forwards-port",
                &["uplink", "private", "echo"]
            )
            .is_err()
        );
        let crossing = CROSSING.written();
        let heading = [
            "ip",
            "netns",
            "exec",
            side.namespace.as_str(),
            "/testd",
            "listen",
            "10.9.0.1",
        ];
        assert_eq!(
            super::listener(&side, own, &claims, "/testd"),
            [&heading[..], &[crossing.as_str(), "tcp/443"]].concat()
        );
        claims.push(claim("neighbour-untold", &["private", "uplink"]));
        assert_eq!(
            super::listener(&side, own, &claims, "/testd"),
            [
                &heading[..],
                &[crossing.as_str(), "tcp/443", "lldp/private"]
            ]
            .concat()
        );
        claims.pop();
        claims.push(claim("neighbour-told", &["uplink", "uplink"]));
        assert_eq!(
            super::listener(&side, own, &claims, "/testd")
                .last()
                .map(String::as_str),
            Some("lldp/private"),
            "every side tells, the networks of no claim among them"
        );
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
}
