// SPDX-License-Identifier: Apache-2.0

//! Standing on the wires: a namespace for each, the card in it, an address as
//! the network gives one, routes to every other network through the machine,
//! and a listener.

use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::path::PathBuf;

use super::clock::Keeping;
use super::lookup::{a_card, found_by_card, looked_up};
use super::ssh::keys;
use super::world::{Beyond, Certified, timekept, zone};
use super::{
    ARRIVING, Address, CROSSING, Device, Prober, RUN, Side, Stand, arrival, card, itself, port, run,
};
use crate::answer::{Running, start_saying};
use crate::asked::Service;
use crate::claim::Claim;

impl Prober {
    /// Stand on every wire: a namespace for each, the card in it, an address
    /// as the network gives one, routes to every other network through the
    /// machine, and a listener.
    #[expect(
        clippy::print_stdout,
        reason = "a program inside an image answers the unit, the serial line or the socket that runs it on its standard streams, never a person (CONTRIBUTING.md §6b)"
    )]
    pub(super) fn up(
        sides: Vec<Side>,
        claims: &[Claim],
        beyond: &Beyond,
        (certified, authority, provider, logins): (&Certified, &str, &str, &str),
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
        prober.paged(&beyond.pages, certified)?;
        prober.worldly(&beyond.resolvers, certified)?;
        prober.clocked(&beyond.clocks, certified)?;
        prober.provide(provider, certified)?;
        println!("{}", atomos_test_world::said::Said::Standing.written());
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
        let (sides, targets, served) = (&self.sides, &self.targets, &mut self.served);
        let absent = arrival::waited(
            sides.iter().map(|side| {
                (
                    side.network.name.as_str(),
                    targets.get(&side.network.name).copied(),
                )
            }),
            |network, until| arrival::everywhere(sides, network, (targets, served), until),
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
    /// ([`listener`]) -- each waited for until it says it listens on all
    /// of its ports ([`super::crossing::LISTENING`]): a listener that is not
    /// listening yet is a route that looks closed.
    fn listening(&mut self, claims: &[Claim]) -> Result<(), String> {
        let itself = itself()?;
        let mut started = Vec::new();
        for side in self.sides.clone() {
            let Some(own) = self.own.get(&side.network.name).copied() else {
                continue;
            };
            let listener = listener(&side, own, claims, &itself);
            let listener: Vec<&str> = listener.iter().map(String::as_str).collect();
            started.push((side.namespace, start_saying(&listener)?));
        }
        heard_listening(started, crate::answer::PATIENCE, &mut self.running)
    }
}

/// Each of `started` -- a listener, by the namespace it listens in --
/// waited for, `within` from now at most, until it says it listens
/// ([`super::crossing::LISTENING`]), and kept in `running` whatever it said.
///
/// # Errors
///
/// The first that said something else, or nothing by then, or ended.
fn heard_listening(
    started: Vec<(String, Running)>,
    within: std::time::Duration,
    running: &mut Vec<Running>,
) -> Result<(), String> {
    let deadline = std::time::Instant::now() + within;
    for (namespace, mut listener) in started {
        let said = listener.first_line(deadline);
        running.push(listener);
        match said {
            Ok(word) if word == super::crossing::LISTENING => {}
            Ok(word) => {
                return Err(format!(
                    "the listener in {namespace} said {word:?}, not that it listens"
                ));
            }
            Err(why) => return Err(format!("the listener in {namespace}: {why}")),
        }
    }
    Ok(())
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
    let mut ports = vec![CROSSING.to_owned()];
    for claim in claims.iter().filter(|claim| claim.kind == "forwards-port") {
        if let [_, to, written, ..] = &claim.fields[..]
            && *to == side.network.name
            && port(written).is_some()
            && !ports.contains(written)
        {
            ports.push(written.clone());
        }
    }
    if claims
        .iter()
        .any(|claim| matches!(claim.kind.as_str(), "neighbour-told" | "neighbour-untold"))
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
pub(super) fn narrowed(claims: &[Claim]) -> BTreeMap<(String, String), String> {
    let mut out = BTreeMap::new();
    for claim in claims.iter().filter(|claim| claim.kind == "forwards-port") {
        if let [from, to, written] = &claim.fields[..]
            && port(written).is_some()
        {
            out.entry((from.clone(), to.clone()))
                .or_insert_with(|| written.clone());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use crate::claim::Claim;

    #[test]
    fn listeners_are_waited_for_until_each_says_it_listens_and_kept_whatever_they_said() {
        // Equivalence partitions of what a listener says: that it listens
        // (waited for, then the next); another word; nothing, as it ended.
        // Each is kept to be stopped with the rest, the one that failed
        // among them.
        use super::heard_listening;
        use crate::answer::start_saying;

        let within = atomos_testkit::timeout::Timeout::Start.duration();
        let listener = |says: &str| {
            let said = format!("echo {says}; exec sleep 60");
            (
                format!("ns-{says}"),
                start_saying(&["sh", "-c", &said]).expect("started"),
            )
        };
        let mut running = Vec::new();
        assert_eq!(
            heard_listening(
                vec![listener("listening"), listener("listening")],
                within,
                &mut running
            ),
            Ok(())
        );
        assert_eq!(running.len(), 2);
        assert_eq!(
            heard_listening(
                vec![
                    listener("listening"),
                    listener("refused"),
                    listener("listening")
                ],
                within,
                &mut running
            ),
            Err("the listener in ns-refused said \"refused\", not that it listens".to_owned())
        );
        assert_eq!(running.len(), 4, "the last never waited for, nor kept");
        let ended = (
            "ns-ended".to_owned(),
            start_saying(&["true"]).expect("started"),
        );
        assert_eq!(
            heard_listening(vec![ended], within, &mut running),
            Err(
                "the listener in ns-ended: it ended before it said a line: exit status: 0"
                    .to_owned()
            )
        );
        assert_eq!(running.len(), 5);
    }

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
        Claim {
            id: format!("firewall:{kind}"),
            origin: "firewall:-".to_owned(),
            live: true,
            kind: kind.to_owned(),
            fields: fields.iter().map(|field| (*field).to_owned()).collect(),
        }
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
            claim("forwards-port", &["uplink", "private", "echo"]),
        ];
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
            [&heading[..], &[CROSSING, "tcp/443"]].concat()
        );
        claims.push(claim("neighbour-untold", &["private", "uplink"]));
        assert_eq!(
            super::listener(&side, own, &claims, "/testd"),
            [&heading[..], &[CROSSING, "tcp/443", "lldp/private"]].concat()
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
            claim("forwards-port", &["lan", "dmz", "udp/53", "10.0.0.9"]),
            claim("forwards-port", &["lan", "dmz", "echo"]),
            claim("forwards-port", &["lan"]),
            claim("routes", &["lan", "dmz", "tcp/80"]),
        ]);
        assert_eq!(
            narrowed.into_iter().collect::<Vec<_>>(),
            [(("lan".to_owned(), "wan".to_owned()), "tcp/443".to_owned()),],
            "the first port each crossing names; nothing for one with no port, nor for a \
             route, nor for a crossing of more fields than its two networks and a port"
        );
    }
}
