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
use super::world::{Beyond, resolver, timekept};
use super::{
    ARRIVING, Address, CROSSING, Device, Prober, RUN, Side, Stand, arrival, card, itself, run,
};
use crate::answer::start;
use crate::asked::Service;

impl Prober {
    /// Stand on every wire: a namespace for each, the card in it, an address
    /// as the network gives one, routes to every other network through the
    /// machine, and a listener -- said into `transcript` once it stands on
    /// the networks the machine waits for.
    pub(super) fn up(
        sides: Vec<Side>,
        claims: &[Claim],
        beyond: &Beyond,
        (clock, authority, provider, logins): (&str, &str, &str, &str),
        devices: Vec<Device>,
        transcript: &crate::transcript::Transcript,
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
            tunnelled: beyond.carried.clone(),
            watch: crate::taken::Watch::machine().clone(),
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
        transcript.say("TESTD probing: on every wire, waiting for the machine");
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
        prober.routed(&run)?;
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
        let resolver = resolver(namespace, &itself()?, own, None);
        let resolver: Vec<&str> = resolver.iter().map(String::as_str).collect();
        self.serving(Service::Dns, &resolver)?;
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
            // At the machine's fixed address on a network another machine
            // runs, known before anything runs; at one that network hands
            // it, found once the world is there ([`Self::found`]).
            Stand::Client | Stand::Leased => {
                self.lease(namespace, &name)?;
                self.targets
                    .extend(side.target().map(|target| (name, target)));
            }
        }
        Ok(())
    }

    /// What the server of the network at `index` among the sides answers
    /// with from the first, where the network is no way out: the hostile
    /// set of a server there ([`crate::dhcp::Aside`], finding acts-r5-1),
    /// which takes a half of the first way out's network; none on a way out.
    fn aside_of(&self, index: usize) -> Option<crate::dhcp::Aside> {
        (!self.sides[index].network.way_out())
            .then(|| crate::dhcp::Aside::of(index, self.way_out_network()))
    }

    /// [`Self::aside_of`] the network the prober stands on in `namespace`:
    /// what the DHCP server started there answers with from the first;
    /// none where it stands on none there.
    pub(super) fn aside_in(&self, namespace: &str) -> Option<crate::dhcp::Aside> {
        let index = self
            .sides
            .iter()
            .position(|side| side.namespace == namespace)?;
        self.aside_of(index)
    }

    /// The network of the machine's first way out the prober stands on, as
    /// a route names it: what a hostile server on a network that is no way
    /// out takes a half of (the study leasewayout's F1).
    fn way_out_network(&self) -> Option<atomos_ip_address::Prefix> {
        self.sides
            .iter()
            .filter(|side| side.network.way_out())
            .find_map(Side::subnet)
            .and_then(|subnet| subnet.parse().ok())
    }

    /// The machine under test on each network it is looked for on
    /// ([`Self::looked_for`]): by its name, as a client of the network asks
    /// the network's resolver for it -- under the domain the network named
    /// with the address -- or, for a class's device, by its card; and
    /// another device of its class beside it ([`Self::found_by`]).
    fn found(&mut self) {
        self.found_by(
            |side, name| looked_up(&side.namespace, name),
            |side, card| found_by_card(&side.namespace, card),
        );
    }

    /// The machine under test on each network it is looked for on, as
    /// `named` finds a name there -- the network's resolver -- and `carded`
    /// a card -- an ARP scan of the network --; and another device of its
    /// class beside it, by its card.
    fn found_by(
        &mut self,
        named: impl Fn(&Side, &str) -> Option<Ipv4Addr>,
        carded: impl Fn(&Side, &str) -> Option<Ipv4Addr>,
    ) {
        let found: Vec<(String, Ipv4Addr, Option<Ipv4Addr>)> = self
            .looked_for()
            .into_iter()
            .filter_map(|(side, lease, by)| {
                let target = if a_card(by) {
                    carded(side, by)
                } else {
                    named(side, &lease.qualified(by))
                }?;
                let other = side
                    .another
                    .as_deref()
                    .and_then(|another| carded(side, another));
                Some((side.network.name.clone(), target, other))
            })
            .collect();
        for (name, target, other) in found {
            self.others.extend(other.map(|other| (name.clone(), other)));
            self.targets.insert(name, target);
        }
    }

    /// Each network the machine under test is looked for on, with the lease
    /// the prober took there and the name or card it is found by: one
    /// another machine of the project runs and handed the prober an address
    /// on, where the machine took its own from that machine too -- one at a
    /// fixed address is where it is written, and is not looked for.
    fn looked_for(&self) -> Vec<(&Side, &super::dhcp::Lease, &str)> {
        self.sides
            .iter()
            .filter(|side| {
                side.stand == Stand::Leased && !self.targets.contains_key(&side.network.name)
            })
            .filter_map(|side| {
                Some((
                    side,
                    self.leased.get(&side.network.name)?,
                    side.named.as_deref()?,
                ))
            })
            .collect()
    }

    /// Wait until the machine is there on every network it is asked on --
    /// or until it has had long enough, and what is asked of it there fails
    /// saying it is not there ([`arrival`]): on a network the prober runs,
    /// once it has taken the address it is handed; beside it, or as a
    /// client of the router another machine runs, at its fixed address, once
    /// it answers for that address on the wire.
    ///
    /// Beyond a provider, the machine's session is up when anything arrives:
    /// the provider puts nothing on the world's wire until the session
    /// carries something, and a machine asks the world for a name or the
    /// time within seconds of being on it.
    ///
    /// What the lease said absent already -- a network the machine handed
    /// the prober no address on ([`Prober::leased_by`]) -- stays so.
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
        self.absent.extend(absent);
    }

    /// From every namespace the prober stands on an address in, every other
    /// network through the machine, each route set by `runner`. From a wire
    /// it holds no address on -- the machine handed it none there, which
    /// every claim asked from there says ([`Prober::leased_by`]) -- none:
    /// no route of the namespace reaches the machine there, and the kernel
    /// refuses a gateway none reaches ("Nexthop has invalid gateway").
    fn routed(&self, runner: super::dhcp::Runner<'_>) -> Result<(), String> {
        for side in &self.sides {
            let Some(via) = self.targets.get(&side.network.name) else {
                continue;
            };
            if !self.own.contains_key(&side.network.name) {
                continue;
            }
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
                    runner(&[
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
/// forwards to its network and every port a claim says does not cross to it
/// -- which only a listener there makes a claim of the ruleset, as a port
/// nothing answers on crosses to nobody -- and, where a claim asks what the
/// machine holds of a link's neighbours, the LLDP agent on its card, which
/// tells the network's name ([`super::announcing`]).
fn listener(side: &Side, own: Ipv4Addr, claims: &[Claim], itself: &str) -> Vec<String> {
    let mut crossed = vec![CROSSING];
    let not_crossing = claims.iter().filter_map(|claim| match &claim.check {
        Check::DoesNotRouteFrom {
            to,
            port: Some(port),
            ..
        } => Some((to.as_str(), *port)),
        _ => None,
    });
    let asked = forwarded(claims)
        .map(|(_, to, port)| (to, port))
        .chain(not_crossing);
    for (to, port) in asked {
        if to == side.network.name && !crossed.contains(&port) {
            crossed.push(port);
        }
    }
    let mut ports: Vec<String> = crossed.iter().map(|port| port.written()).collect();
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
    use std::cell::RefCell;
    use std::net::Ipv4Addr;
    use std::time::Duration;

    use atomos_monotonic::Moved;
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
        for (handed, by) in [
            (
                "uplink\trouter\t-\t10.9.0.1/24\t10.9.0.100-10.9.0.200\t-\n",
                "router",
            ),
            (
                "uplink\t52:54:00:7a:10:02\t52:54:00:7a:10:03\t10.9.0.1/24\t\
                 10.9.0.100-10.9.0.200\t-\n",
                "52:54:00:7a:10:02",
            ),
        ] {
            let sides = plan(
                &networks(ROUTER).expect("read"),
                &[wire("uplink"), wire("private")],
                &provided(handed).expect("read"),
                &[],
            )
            .expect("planned");
            assert_eq!(sides[0].stand, Stand::Leased);
            let mut prober = standing(sides);
            assert_eq!(prober.looked_for().len(), 0, "no lease taken: {handed}");
            prober.found();
            assert!(prober.targets.is_empty(), "{handed}");
            prober.leased.insert(
                "uplink".to_owned(),
                Lease {
                    server: None,
                    domain: Some("lan.example.org".to_owned()),
                },
            );
            let looked_for: Vec<(&str, &str)> = prober
                .looked_for()
                .into_iter()
                .map(|(side, _, named)| (side.network.name.as_str(), named))
                .collect();
            assert_eq!(looked_for, [("uplink", by)], "{handed}");
            prober.found();
            assert!(
                prober.targets.is_empty() && prober.others.is_empty(),
                "{handed}"
            );
        }
        // At a fixed address, the lease the prober's own: the machine is
        // where its address is written, and is not looked for.
        let sides = plan(
            &networks(ROUTER).expect("read"),
            &[wire("office")],
            &provided("office\trouter\t-\t10.20.0.1/16\t10.20.1.0-10.20.1.255\t-\n").expect("read"),
            &[],
        )
        .expect("planned");
        assert_eq!(sides[0].stand, Stand::Leased);
        let written = sides[0].target().expect("a fixed address");
        let mut prober = standing(sides);
        prober.leased.insert(
            "office".to_owned(),
            Lease {
                server: None,
                domain: Some("office.example.org".to_owned()),
            },
        );
        assert_eq!(prober.looked_for().len(), 1, "its address not yet known");
        prober.targets.insert("office".to_owned(), written);
        assert_eq!(prober.looked_for().len(), 0, "its address known");
        prober.found();
        assert_eq!(
            prober.targets.get("office"),
            Some(&"10.20.0.5".parse().expect("an address"))
        );
    }

    #[test]
    fn the_machine_is_found_by_its_name_or_a_class_s_device_by_its_card() {
        // As the network's resolver finds a name under the domain the
        // lease named and an ARP scan a card: the machine where each was
        // found, and another device of its class beside it by its card.
        use super::super::Wire;
        use super::super::dhcp::Lease;
        use super::super::layout::{networks, plan, provided};
        use super::super::tests::{ROUTER, standing};

        let wire = |network: &str| Wire {
            network: network.to_owned(),
            mac: "52:54:00:00:00:01".to_owned(),
            tagged: false,
        };
        // Found: by its name under the network's domain, or a class's device
        // by its card with another of its class beside it.
        let (router, other) = (
            std::net::Ipv4Addr::new(10, 9, 0, 120),
            std::net::Ipv4Addr::new(10, 9, 0, 121),
        );
        for (handed, asked) in [
            (
                "uplink\trouter\t-\t10.9.0.1/24\t10.9.0.100-10.9.0.200\t-\n",
                ("router.lan.example.org", None),
            ),
            (
                "uplink\t52:54:00:7a:10:02\t52:54:00:7a:10:03\t10.9.0.1/24\t\
                 10.9.0.100-10.9.0.200\t-\n",
                ("52:54:00:7a:10:02", Some(other)),
            ),
        ] {
            let sides = plan(
                &networks(ROUTER).expect("read"),
                &[wire("uplink")],
                &provided(handed).expect("read"),
                &[],
            )
            .expect("planned");
            let mut prober = standing(sides);
            prober.leased.insert(
                "uplink".to_owned(),
                Lease {
                    server: None,
                    domain: Some("lan.example.org".to_owned()),
                },
            );
            prober.found_by(
                |_, name| (name == asked.0).then_some(router),
                |_, card| {
                    Some(if card == "52:54:00:7a:10:03" {
                        other
                    } else {
                        router
                    })
                },
            );
            assert_eq!(prober.targets.get("uplink"), Some(&router), "{handed}");
            assert_eq!(prober.others.get("uplink").copied(), asked.1, "{handed}");
        }
    }

    #[test]
    fn a_machine_there_on_every_network_at_once_is_said_absent_only_where_it_handed_nothing() {
        // Where another machine runs each network and hands the machine its
        // address, the prober waits for nothing of its own: the machine is
        // there on each at once -- found by its name, at the address it was
        // found at, too -- but where it handed the prober no address, which
        // the lease said already, it stays absent. (One at an address
        // written there is waited for by ARP, as beside it: `arrival`'s
        // table.)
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
            &provided("uplink\trouter\t-\t10.9.0.1/24\t10.9.0.100-10.9.0.200\t-\n").expect("read"),
            &[],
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
            .insert("private".to_owned(), "handed nothing".to_owned());
        prober.taken();
        assert_eq!(
            prober.absent.into_iter().collect::<Vec<_>>(),
            [("private".to_owned(), "handed nothing".to_owned())]
        );
    }

    /// The router's uplink, which the prober serves at 198.18.0.1 and hands
    /// the machine 198.18.0.10 on, and its private network, which the
    /// machine runs at 192.168.10.1 and the prober takes a lease on.
    fn served_and_leased() -> super::Prober {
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
            &provided("").expect("read"),
            &[],
        )
        .expect("planned");
        sides[0].stand = Stand::Server {
            own: Ipv4Addr::new(198, 18, 0, 1),
            target: Ipv4Addr::new(198, 18, 0, 10),
            prefix: 24,
        };
        assert_eq!(sides[1].stand, Stand::Client);
        let mut prober = standing(sides);
        prober
            .own
            .insert("uplink".to_owned(), Ipv4Addr::new(198, 18, 0, 1));
        prober
            .targets
            .insert("uplink".to_owned(), Ipv4Addr::new(198, 18, 0, 10));
        prober
            .targets
            .insert("private".to_owned(), Ipv4Addr::new(192, 168, 10, 1));
        prober
    }

    /// What busybox's DHCP client says when no server answered it.
    const UNANSWERED: &str = "udhcpc: started, v1.37.0\nudhcpc: broadcasting discover\n\
                              udhcpc: broadcasting discover\nudhcpc: no lease, failing\n";

    /// The kernel of the prober's namespaces, as routes are set in them: a
    /// route from `probe1` refused as the kernel refuses a gateway no route
    /// of the namespace reaches, where its wire holds no address
    /// (`fib_check_nh_v4_gw`); every other taken, and written down.
    fn kernel(
        addressed: bool,
        routes: &RefCell<Vec<String>>,
    ) -> impl Fn(&[&str]) -> Result<String, String> {
        move |argv: &[&str]| {
            let line = argv.join(" ");
            if line.starts_with("ip -n probe1 route") && !addressed {
                return Err(format!("{line}: Error: Nexthop has invalid gateway."));
            }
            routes.borrow_mut().push(line);
            Ok(String::new())
        }
    }

    /// `prober` asking for a lease on private that no server answers,
    /// each exchange `taking` on `clock`: the exchanges asked.
    fn unanswered(prober: &mut super::Prober, clock: &Moved, taking: Duration) -> Vec<String> {
        let exchanges = RefCell::new(Vec::new());
        let unanswered = |argv: &[&str]| {
            exchanges.borrow_mut().push(argv.join(" "));
            clock.advance(taking);
            Err(UNANSWERED.to_owned())
        };
        let shown = |argv: &[&str]| {
            assert_eq!(argv.join(" "), "ip -n probe1 -br address show dev wire");
            Ok("wire@if3         UP             \n".to_owned())
        };
        prober
            .leased_by(("probe1", "private"), (&unanswered, &shown), clock)
            .expect("a lease not handed is no error of the prober's");
        exchanges.into_inner()
    }

    /// Why private is absent where its server answered `exchanges` of them.
    fn handed_none(exchanges: u32) -> String {
        format!(
            "the machine handed the prober no address on private within 180s: {exchanges} \
             exchanges of DHCP brought none, the last saying \"udhcpc: no lease, failing\"; \
             the prober's card there, wire in probe1, stood as \"wire@if3 UP\""
        )
    }

    #[test]
    fn a_lease_never_handed_says_the_network_absent_with_the_time_the_exchanges_and_the_card() {
        // The machine's DHCP server on private answers no exchange (the
        // threat feeds' gateway, 2026-12-25: its Kea of voice never held its
        // port). The prober asks until the time the machine has to arrive is
        // over -- an exchange ending 4 s short of it is followed by one more
        // -- and then says the network absent: with the time, the
        // exchanges, what the client said last and what the card stood as.
        let mut prober = served_and_leased();
        let exchanges = unanswered(&mut prober, &Moved::new(), Duration::from_secs(16));
        assert_eq!(exchanges.len(), 12, "11 x 16 s = 176 s, then one more");
        assert!(
            exchanges.iter().all(|exchange| exchange.starts_with(
                "ip netns exec probe1 busybox udhcpc -i wire -n -q -f -a450 -A 10 -t 5 -T 3 -s"
            )),
            "{exchanges:?}"
        );
        assert_eq!(
            prober.absent.get("private"),
            Some(&handed_none(12)),
            "{:?}",
            prober.absent
        );
        assert!(prober.leased.is_empty() && !prober.own.contains_key("private"));
    }

    #[test]
    fn a_lease_never_handed_says_one_exchange_and_nothing_said_as_such() {
        // One exchange that took the whole time, and a client that said
        // nothing: said in the singular, and as nothing.
        let mut prober = served_and_leased();
        let clock = Moved::new();
        let silent = |_: &[&str]| {
            clock.advance(super::ARRIVING);
            Err(" \n".to_owned())
        };
        let shown = |_: &[&str]| Ok("wire@if3 UP".to_owned());
        prober
            .leased_by(("probe1", "private"), (&silent, &shown), &clock)
            .expect("no lease");
        assert_eq!(
            prober.absent.get("private").map(String::as_str),
            Some(
                "the machine handed the prober no address on private within 180s: 1 exchange of \
                 DHCP brought none, the last saying nothing; the prober's card there, wire in \
                 probe1, stood as \"wire@if3 UP\""
            )
        );
    }

    #[test]
    fn no_route_leaves_a_wire_the_prober_holds_no_address_on() {
        // No route is set from private, whose wire holds no address, where
        // the kernel would refuse the machine as a gateway; from the uplink
        // the prober stands on, private is routed through the machine.
        let mut prober = served_and_leased();
        unanswered(&mut prober, &Moved::new(), Duration::from_secs(15));
        let routes = RefCell::new(Vec::new());
        prober
            .routed(&kernel(false, &routes))
            .expect("no route from a wire without an address");
        assert_eq!(
            routes.into_inner(),
            ["ip -n probe0 route replace 192.168.10.0/24 via 198.18.0.10"]
        );
    }

    #[test]
    fn nothing_is_asked_from_or_of_a_network_the_machine_handed_no_address_on() {
        // Every claim asked from private, or of the machine there, answers
        // with why; what is asked from the uplink of the machine there is
        // asked. A crossing from or to private is never asked: one that
        // cannot get through would hold "nothing crosses" of nothing.
        let mut prober = served_and_leased();
        unanswered(&mut prober, &Moved::new(), Duration::from_secs(15));
        let why = handed_none(12);
        for (from, on) in [
            ("private", "private"),
            ("private", "uplink"),
            ("uplink", "private"),
        ] {
            assert_eq!(
                prober.approach(from, on).map(|(_, address)| address),
                Err(why.clone()),
                "{from} -> {on}"
            );
        }
        assert_eq!(
            prober
                .approach("uplink", "uplink")
                .map(|(_, address)| address),
            Ok(Ipv4Addr::new(198, 18, 0, 10))
        );
        for (from, to) in [("private", "uplink"), ("uplink", "private")] {
            for should in [true, false] {
                assert_eq!(
                    prober.crossing(
                        from,
                        to,
                        super::super::Asked::Port(super::super::CROSSING),
                        should
                    ),
                    crate::answer::Answer::Unasked(format!("not asked: {why}")),
                    "{from} -> {to}, should cross: {should}"
                );
            }
        }
    }

    #[test]
    fn whether_a_client_is_handed_an_address_is_not_asked_where_the_machine_handed_none() {
        // A client asking for an address on private, where the machine
        // handed the prober none: neither that one is handed nor that none
        // is is asked -- that nothing is handed would hold of a machine
        // that is not there.
        let mut prober = served_and_leased();
        unanswered(&mut prober, &Moved::new(), Duration::from_secs(15));
        let why = handed_none(12);
        for should in [true, false] {
            assert_eq!(
                prober.handed("private", "192.168.10.100-192.168.10.200", should),
                crate::answer::Answer::Unasked(format!("not asked: {why}")),
                "should be handed: {should}"
            );
        }
    }

    #[test]
    fn nothing_is_asked_from_a_network_the_machine_was_not_there_on() {
        // The machine never took the address the prober serves on the
        // uplink (absent by arrival, not by a lease): nothing is asked
        // from there either, neither of the machine there nor through it.
        let mut prober = served_and_leased();
        prober
            .targets
            .insert("private".to_owned(), Ipv4Addr::new(192, 168, 10, 1));
        prober
            .own
            .insert("private".to_owned(), Ipv4Addr::new(192, 168, 10, 100));
        let why = "the machine was not there at 198.18.0.10 on uplink within 180s of the prober \
                   standing there";
        prober.absent.insert("uplink".to_owned(), why.to_owned());
        assert_eq!(
            prober
                .approach("uplink", "private")
                .map(|(_, address)| address),
            Err(why.to_owned())
        );
        assert_eq!(
            prober
                .approach("private", "private")
                .map(|(_, address)| address),
            Ok(Ipv4Addr::new(192, 168, 10, 1))
        );
    }

    #[test]
    fn a_lease_handed_late_is_stood_on_and_routed_from() {
        // The machine boots slowly: its server answers the third exchange.
        // The prober holds the address it was handed, defends it, and
        // routes the uplink through the machine from it.
        let mut prober = served_and_leased();
        let clock = Moved::new();
        let tried = RefCell::new(0_u32);
        let late = |_: &[&str]| {
            clock.advance(Duration::from_secs(15));
            *tried.borrow_mut() += 1;
            if *tried.borrow() < 3 {
                Err(UNANSWERED.to_owned())
            } else {
                Ok("server 192.168.10.1\ndomain private.example.org\n".to_owned())
            }
        };
        let holding = |argv: &[&str]| {
            let line = argv.join(" ");
            Ok(if line.ends_with("addr show dev wire") {
                "2: wire    inet 192.168.10.100/24 brd 192.168.10.255 scope global wire".to_owned()
            } else {
                "link/ether 7e:21:90:60:47:ad".to_owned()
            })
        };
        prober
            .leased_by(("probe1", "private"), (&late, &holding), &clock)
            .expect("leased");
        assert_eq!(*tried.borrow(), 3);
        assert!(prober.absent.is_empty(), "{:?}", prober.absent);
        assert_eq!(
            prober.own.get("private"),
            Some(&Ipv4Addr::new(192, 168, 10, 100))
        );
        assert_eq!(
            prober.leased.get("private").map(|lease| lease.server),
            Some(Some(Ipv4Addr::new(192, 168, 10, 1)))
        );

        let routes = RefCell::new(Vec::new());
        prober.routed(&kernel(true, &routes)).expect("routed");
        assert_eq!(
            routes.into_inner(),
            [
                "ip -n probe0 route replace 192.168.10.0/24 via 198.18.0.10",
                "ip -n probe1 route replace 198.18.0.0/24 via 192.168.10.1",
            ]
        );
    }

    #[test]
    fn a_lease_whose_address_the_card_does_not_hold_is_absent_with_the_card_s_state() {
        // Handed, but the client's script put nothing on the card: no
        // address to stand on, said with what the card shows -- or why it
        // could not be shown.
        for (shown, state) in [
            (Ok("wire@if3 DOWN"), "wire@if3 DOWN"),
            (
                Err("ip -n probe1 -br address show dev wire: Cannot find device \"wire\""),
                "unknown (ip -n probe1 -br address show dev wire: Cannot find device \"wire\")",
            ),
        ] {
            let mut prober = served_and_leased();
            let clock = Moved::new();
            let handed = |_: &[&str]| Ok("server 192.168.10.1\n".to_owned());
            let runner = |argv: &[&str]| {
                if argv.contains(&"-br") {
                    shown.map(str::to_owned).map_err(str::to_owned)
                } else {
                    Ok(String::new())
                }
            };
            prober
                .leased_by(("probe1", "private"), (&handed, &runner), &clock)
                .expect("leased");
            assert_eq!(
                prober.absent.get("private").map(String::as_str),
                Some(
                    format!(
                        "the machine handed the prober an address on private, and its card \
                         there, wire in probe1, holds none: it stood as \"{state}\""
                    )
                    .as_str()
                )
            );
            assert!(!prober.own.contains_key("private"));
        }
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
            &[],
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
        crate::program::tests::claimed(&format!("firewall:{kind}"), kind, fields)
    }

    #[test]
    fn a_side_s_listener_answers_its_ports_and_tells_its_network_where_neighbours_are_asked() {
        // Requirement: REQ-NET-809's claims (roadmap M21.6). Technique:
        // partition -- a route forwarded to the side's network and to
        // another, a port named twice, a port that does not cross and a
        // crossing without one, no neighbour asked and one asked.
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
            &[],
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
        // A port a claim says does not cross to the side is listened on
        // too: only a listener there makes the claim one of the ruleset
        // (M5.61, M5.124). One that names no port crosses on the crossing
        // port alone.
        claims.push(claim("no-route", &["lan", "private", "tcp/25"]));
        claims.push(claim("no-route", &["lan", "private"]));
        assert_eq!(
            super::listener(&side, own, &claims, "/testd"),
            [&heading[..], &[crossing.as_str(), "tcp/443", "tcp/25"]].concat()
        );
        claims.truncate(4);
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
        // Each read by the daemon's tree as `listen` (REQ-ARG-17).
        assert_eq!(
            crate::program::tests::reached(
                &super::listener(&side, own, &claims, "/testd"),
                "/testd"
            ),
            ["listen"]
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

    /// The prober's side of the network `name`, whose machine reaches the
    /// internet as `internet`: the prober its DHCP server at `own`, in the
    /// namespace `probe-<name>`.
    fn served_side(
        name: &str,
        internet: super::super::Internet,
        own: Ipv4Addr,
    ) -> super::super::Side {
        use super::super::{Address, Network, Side, Stand};

        Side {
            network: Network {
                name: name.to_owned(),
                provider: false,
                address: Address::Dhcp,
                vlan: None,
                internet,
                range: None,
                subnet: None,
            },
            wire: None,
            namespace: format!("probe-{name}"),
            stand: Stand::Server {
                own,
                target: Ipv4Addr::new(10, 0, 0, 10),
                prefix: 24,
            },
            named: None,
            another: None,
        }
    }

    /// Verifies: REQ-NET-875. Technique: partition -- a way out the prober
    /// serves, a network that is no way out alone, none. Oracle:
    /// specification: the network of the first way out, as a route names
    /// it, whose half a hostile server aside takes (the study leasewayout's
    /// F1); none where no way out stands; the hostile set the server of the
    /// network that is no way out answers with, by its index and by its
    /// namespace, and none of the way out's.
    #[test]
    fn the_way_out_s_network_is_the_first_way_out_s_subnet() {
        use super::super::Internet;
        use super::super::tests::standing;

        let side = served_side;
        let aside = side("storage", Internet::None, Ipv4Addr::new(10, 101, 0, 1));
        let way_out = side("uplink", Internet::Outbound, Ipv4Addr::new(10, 100, 0, 1));
        let both = standing(vec![aside.clone(), way_out]);
        assert_eq!(
            both.way_out_network(),
            Some("10.100.0.0/24".parse().expect("a prefix"))
        );
        // The server of the network that is no way out hostile from the
        // first, taking a half of the way out's network; the way out's not.
        assert_eq!(
            both.aside_of(0),
            Some(crate::dhcp::Aside::of(
                0,
                Some("10.100.0.0/24".parse().expect("a prefix"))
            ))
        );
        assert_eq!(both.aside_of(1), None);
        // And by the namespace a server is started in: none where the
        // prober stands on no network.
        assert_eq!(both.aside_in("probe-storage"), both.aside_of(0));
        assert_eq!(both.aside_in("probe-uplink"), None);
        assert_eq!(both.aside_in("probe-none"), None);
        assert_eq!(standing(vec![aside]).way_out_network(), None);
        assert_eq!(standing(Vec::new()).way_out_network(), None);
    }

    /// Verifies: REQ-NET-876 (the test world's hostile server, started).
    /// Technique: partition -- a DHCP server in the namespace of a network
    /// that is no way out, one in the way out's, a resolver beside the
    /// first, a server that does not start. Oracle: specification -- what
    /// each is started with and kept as: the aside lease and the hostile
    /// set of the network's `Prober::aside_in` after the
    /// server's own words on the network that is no way out alone
    /// (`crate::dhcp::started_aside`), and why one did not start.
    #[test]
    fn a_dhcp_server_of_a_network_that_is_no_way_out_is_started_hostile_from_the_first() {
        use super::super::tests::standing;
        use super::super::{Internet, Service};

        let mut prober = standing(vec![
            served_side("storage", Internet::None, Ipv4Addr::new(10, 101, 0, 1)),
            served_side("uplink", Internet::Outbound, Ipv4Addr::new(10, 100, 0, 1)),
        ]);
        // Stand-ins that run until dropped, the namespace where `ip netns
        // exec` names it.
        let server = |namespace: &'static str| {
            [
                "sh",
                "-c",
                "exec cat",
                namespace,
                "serve-dhcp",
                "wire",
                "10.101.0.1",
                "10.101.0.10",
                "24",
                "/dev/null",
            ]
        };
        prober
            .serving(Service::Dhcp, &server("probe-storage"))
            .expect("started");
        prober
            .serving(Service::Dhcp, &server("probe-uplink"))
            .expect("started");
        prober
            .serving(Service::Dns, &["sh", "-c", "exec cat", "probe-storage"])
            .expect("started");
        let aside = prober.aside_in("probe-storage");
        assert!(aside.is_some());
        let kept: Vec<_> = prober
            .served
            .iter()
            .map(|served| (served.argv.clone(), served.aside, served.running.is_some()))
            .collect();
        assert_eq!(
            kept,
            [
                (
                    crate::dhcp::started_aside(&server("probe-storage"), aside),
                    aside,
                    true
                ),
                (
                    crate::dhcp::started_aside(&server("probe-uplink"), None),
                    None,
                    true
                ),
                (
                    crate::dhcp::started_aside(&["sh", "-c", "exec cat", "probe-storage"], None),
                    None,
                    true
                ),
            ]
        );
        assert!(
            kept[0].0.len() > server("probe-storage").len() + 1,
            "{:?}",
            kept[0].0
        );
        // One that does not start is kept as none.
        assert!(
            prober
                .serving(Service::Dhcp, &["/nonexistent/serve-dhcp"])
                .is_err()
        );
        assert_eq!(prober.served.len(), 3);
    }
}
