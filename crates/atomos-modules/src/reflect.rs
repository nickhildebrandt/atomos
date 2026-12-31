// SPDX-License-Identifier: Apache-2.0

//! `reflect` -- multicast DNS and SSDP passed one way between the networks
//! a router provides, along the firewall's allowances (roadmap M5.68), by
//! `atomos-reflect`, a program of atomos's own.
//!
//! A device sees an announcement only if it may reach what is announced
//! (network-isolation research section 5.1). What it may reach is
//! [`atomos_config::reflection`]'s, derived once from the routes and the
//! openings of the project's machines on a network whose clients are kept
//! apart; nothing here decides it again.
//!
//! What the build writes for it, where anything is reflected:
//!
//! - **Its table**, [`TABLE`], written by the program's own writer
//!   ([`Table::json`]) and read back by its own reader ([`table::read`])
//!   before it is written, so that the build never lays down a table the
//!   program would refuse: the networks that take part, each with the
//!   machine's address and its prefix, every pair of an announcing network
//!   and a listening one with what the listener may reach, and the port
//!   the SSDP searches are sent from
//!   ([`atomos_config::openings::REFLECTOR_SEARCH_PORT`], which the
//!   firewall opens on each announcing network).
//! - **Two units**, [`MDNS_UNIT`] and [`SSDP_UNIT`], one for each protocol,
//!   through the unit module and so under the baseline every unit carries:
//!   a user of the moment, with no capability -- the ports 5353 and 1900
//!   are unprivileged, joining a group asks for nothing, and binding a
//!   socket to its card asks for nothing since Linux 5.7 -- local sockets
//!   for systemd's notification and IPv4's alone, as atomos's networks are
//!   IPv4 alone (Q-570) -- a card's index is asked over an IPv4 socket, so
//!   no netlink either -- no call only a capability makes (`@privileged`),
//!   no device, and a small budget. They stand in the network's layer of
//!   the base (decision 0152), beside the resolver whose protocol mDNS is
//!   and DHCP: what a router provides between its networks never depends on
//!   what runs above its base.
//!   Each tells systemd it is ready and that it is alive, and is started
//!   again after it failed or hung, never given up on: the program ends
//!   with `EX_TEMPFAIL`, 75 ([`atomos_reflect::serving::RESTART`]),
//!   whenever a card appears, vanishes or is numbered anew -- a failure to
//!   systemd, which starts it again with every card as it then is.
//!
//! Where nothing is reflected -- no route between two networks this machine
//! provides with a wire and no internet behind them, and no machine of the
//! project's opening anything on a network whose clients are kept apart --
//! nothing of it is written, and the build puts no program in.
//!
//! The program itself is not written here: it is one of the programs atomos
//! ships for the target, and the build puts it into the image where this
//! module writes its units.

use std::collections::BTreeSet;

use atomos_config::error::Location;
use atomos_config::layers::Layer;
use atomos_config::openings::REFLECTOR_SEARCH_PORT;
use atomos_config::reflection::{self, MDNS_UNIT, SSDP_UNIT, TABLE};
use atomos_config::schema::firewall::Protocol;
use atomos_config::schema::{Config, at};
use atomos_modulekit::build::Build;
use atomos_modulekit::effects::Place;
use atomos_modulekit::material::Generated;
use atomos_modulekit::module::{Error, Legacy, Module, ModuleId, Runs};
use atomos_modulekit::step::Step;
use atomos_program_manifest::{
    Kind, Limits, Network, ProgramManifest, Recovery, Restart, SystemCalls,
};
use atomos_reflect::table::{self, Table};

use crate::systemd::{self, Service, Stage};
use crate::systemfile::{self, SystemFile};

/// The name the configuration and the build log use.
pub const ID: ModuleId = ModuleId::new("reflect");

/// The input holding the table, as its file holds it.
const INPUT: &str = "table";

/// How long an instance may go without a sign of life before systemd takes
/// it for hung: it says one at every tick of its loop, once a second
/// (`atomos_reflect::serving::TICK`), so a minute is sixty missed.
const WATCHDOG: &str = "1min";

/// How an instance is started again after it ended asking for it -- a card
/// changed -- or failed or hung: after two seconds, as a card that appears
/// is usually given its address within them, then waits that grow to a
/// minute, for as long as it fails, and never given up on.
const RECOVERY: Recovery = Recovery {
    first: "2s",
    steps: 5,
    last: "1min",
};

/// The most memory an instance may take: what it remembers is bounded in
/// number and in size, every network's and pair's together where it grows
/// with them -- records passed of at most a datagram each, announcements
/// and searches of names of at most 512 bytes, names and senders a few
/// thousand each (`atomos_reflect::mdns::MOST_PASSED`,
/// `atomos_reflect::ssdp::MOST_ANNOUNCED`,
/// `atomos_reflect::limit::SENDERS_KEPT`) -- and a datagram is read into a
/// buffer of 9,000 bytes at most.
const MEMORY: &str = "64M";

/// The most tasks an instance may have: one thread does everything (one
/// loop, decision 0149), and the rest is room.
const TASKS: u32 = 4;

/// The two instances, each by its protocol's word, which the program is
/// started with, its unit and what it does.
const INSTANCES: [(&str, &str, &str); 2] = [
    (
        "mdns",
        MDNS_UNIT,
        "Reflect multicast DNS one way between the networks the firewall lets reach each other",
    ),
    (
        "ssdp",
        SSDP_UNIT,
        "Reflect SSDP one way between the networks the firewall lets reach each other",
    ),
];

/// The unit of the instance `word`, called `unit`: what it reflects, its
/// table read-only, and no more than it needs, in the network's layer.
fn unit(word: &str, unit: &str, description: &str) -> Service {
    let mut service = Service::declared(ProgramManifest {
        kind: Kind::Notify,
        watchdog: Some(WATCHDOG.to_owned()),
        restart: Restart::Recovering(RECOVERY),
        // It does not start without its table, which it is handed by its
        // path and is said a missing one with.
        readable: vec![TABLE.to_owned()],
        // No device: it reaches the network through sockets alone.
        private_devices: true,
        // No call only a capability makes, beyond the baseline's filter.
        refused_calls: vec![SystemCalls::Privileged],
        limits: Limits {
            memory: Some(MEMORY.to_owned()),
            tasks: Some(TASKS),
            ..Limits::default()
        },
        ..ProgramManifest::new(unit.trim_end_matches(".service"), description)
            .program(&atomos_programs::REFLECT, &[word, TABLE])
            .reaching(Network::Ipv4)
    })
    .in_layer(Layer::Network)
    .at_boot(
        Stage::MultiUser,
        "what it reflects between the networks comes at any time, which nothing asks for",
    );
    // Once the networks it provides are up with their addresses, which
    // it binds and joins by: a card not there yet is left out, and its
    // arrival starts the instance again. Waited for by no target, which
    // would wait for `network-online.target` with it: a network that never
    // answers -- the uplink's, whose lease `NetworkManager` waits for as it
    // starts -- would hold the boot.
    service.after = vec!["network-online.target".to_owned()];
    service.wants = vec!["network-online.target".to_owned()];
    service.waited_for_by_no_target()
}

/// The table [`reflection`] derives for `config`, in the program's own
/// form, or `None` where nothing is reflected.
///
/// # Errors
///
/// As [`tabled`].
fn derived(config: &Config) -> Result<Option<Table>, Error> {
    tabled(reflection::pairs(config), |pairs| {
        reflection::networks_of(config, pairs)
    })
}

/// The table of `pairs`, with the networks `networks_of` gives for them, in
/// the program's own form, or `None` where there is no pair.
///
/// # Errors
///
/// [`Error::Unsupported`] where a network's name is no interface's, a
/// host no IPv4 address ([`reach_of`]), or the table one the program's own
/// reader refuses ([`held_to_the_reader`]).
fn tabled(
    pairs: Vec<reflection::Pair>,
    networks_of: impl FnOnce(&[reflection::Pair]) -> Vec<reflection::Reflected>,
) -> Result<Option<Table>, Error> {
    if pairs.is_empty() {
        return Ok(None);
    }
    let networks = networks_of(&pairs)
        .into_iter()
        .map(|network| {
            // Read as the program reads it, by the one reader of a network
            // card's name: the table holds the name read.
            let name =
                systemfile::interface(ID, &network.name, "a network the reflector reflects on")?;
            Ok(table::Network {
                name,
                address: network.address.into(),
                prefix: network.prefix,
                routers: network.routers.into_iter().map(Into::into).collect(),
            })
        })
        .collect::<Result<_, Error>>()?;
    let mut written = Vec::new();
    for pair in pairs {
        let reach = pair
            .reach
            .into_iter()
            .map(|one| reach_of(one, (&pair.announcer, &pair.listener)))
            .collect::<Result<_, _>>()?;
        written.push(table::Pair {
            announcer: pair.announcer,
            listener: pair.listener,
            reach,
        });
    }
    held_to_the_reader(Table {
        search_port: REFLECTOR_SEARCH_PORT,
        networks,
        pairs: written,
    })
    .map(Some)
}

/// One reach of the pair from `announcer` to `listener`, in the program's
/// own form.
///
/// # Errors
///
/// [`Error::Unsupported`] where its host is no IPv4 address: a mistake of
/// the derivation, whose hosts are the addresses of the project's machines,
/// which a project's assembly holds to IPv4 hosts of their networks.
fn reach_of(
    one: reflection::Reach,
    (announcer, listener): (&str, &str),
) -> Result<table::Reach, Error> {
    let host = one
        .host
        .map(|host| {
            host.parse().map_err(|_| Error::Unsupported {
                module: ID,
                problem: format!(
                    "{host:?}, reached from {listener} on {announcer}, is no IPv4 address"
                ),
            })
        })
        .transpose()?;
    let ports = one.ports.map_or(table::Ports::Every, |listed| {
        table::Ports::Listed(
            listed
                .into_iter()
                .map(|(protocol, number)| table::Port {
                    transport: match protocol {
                        Protocol::Tcp => table::Transport::Tcp,
                        Protocol::Udp => table::Transport::Udp,
                    },
                    number,
                })
                .collect::<BTreeSet<_>>(),
        )
    });
    Ok(table::Reach { host, ports })
}

/// `derived`, held to the program's own reader: what it would refuse at
/// its start is refused here, before an image carries it.
///
/// # Errors
///
/// [`Error::Unsupported`] where the reader refuses it: a mistake of the
/// derivation, which writes what the configuration's checks let through.
fn held_to_the_reader(derived: Table) -> Result<Table, Error> {
    table::read(derived.json().as_bytes()).map_err(|error| Error::Unsupported {
        module: ID,
        problem: format!(
            "the reflector's table, as derived, is one it refuses: {}",
            atomos_error::said(&error)
        ),
    })?;
    Ok(derived)
}

/// Where the configuration asks for the reflector, for the step's refusal
/// to name: the first route between two networks it reflects on, or the
/// network whose clients are kept apart and a machine of the project's
/// opens something on.
fn declared_at(config: &Config, table: &Table) -> (&'static str, Option<Location>) {
    let routed = table.pairs.iter().find_map(|pair| {
        config.firewall.routes.iter().find(|route| {
            route.from.value == pair.listener
                && route.to.value == pair.announcer
                && pair.listener != pair.announcer
        })
    });
    if let Some(route) = routed {
        return ("firewall.routes.from", Some(at(&route.from)));
    }
    let apart = table
        .pairs
        .iter()
        .find(|pair| pair.listener == pair.announcer)
        .and_then(|pair| {
            config
                .networks
                .iter()
                .find(|network| network.name.value == pair.announcer)
        });
    // A network that keeps its clients apart writes no `isolation`, which
    // says only a departure from the standard (decision 0100): its name is
    // where it is asked for.
    ("networks.name", apart.map(|network| at(&network.name)))
}

/// The module.
#[derive(Debug)]
pub struct Reflect;

impl Module for Reflect {
    fn id(&self) -> ModuleId {
        ID
    }

    fn after(&self) -> &'static [ModuleId] {
        &[systemfile::ID, systemd::ID]
    }

    /// `atomos-reflect`, everyone's to run: its units run it as a user of
    /// the moment.
    fn programs(&self) -> &'static [Runs] {
        &[Runs {
            program: &atomos_programs::REFLECT,
            mode: 0o755,
        }]
    }

    /// For a machine that reflects anything -- a pair of the networks it
    /// provides (roadmap M5.68): the condition its units are written on.
    fn runs(&self, config: &Config, _: &atomos_programs::Program) -> bool {
        !reflection::pairs(config).is_empty()
    }

    fn legacy(&self) -> Option<&dyn Legacy> {
        Some(self)
    }
}

impl Legacy for Reflect {
    fn steps(&self, config: &Config, _generated: &Generated) -> Result<Vec<Step>, Error> {
        let Some(derived) = derived(config)? else {
            return Ok(Vec::new());
        };
        let (field, location) = declared_at(config, &derived);
        let mut step = Step::new(
            ID,
            format!(
                "Reflect multicast DNS and SSDP along {} {}",
                derived.pairs.len(),
                if derived.pairs.len() == 1 {
                    "pair of networks"
                } else {
                    "pairs of networks"
                }
            ),
            crate::limits::WRITES,
        )
        .writes(Place::path(TABLE))
        .declared(field, location)
        .with(INPUT, derived.json());
        for (word, name, description) in INSTANCES {
            step = step.reads(Place::path(format!("{}/{name}", systemd::PACKAGED)));
            for place in systemd::written_by(&unit(word, name, description)) {
                step = step.writes(place);
            }
        }
        Ok(vec![systemd::presets::deciding(step)])
    }

    fn run(&self, step: &Step, build: &mut Build<'_>) -> Result<(), Error> {
        let Some(text) = step.inputs.get(INPUT) else {
            return Err(Error::Unsupported {
                module: ID,
                problem: format!(
                    "a step with no {INPUT} in it, which the planner does not produce"
                ),
            });
        };
        // JSON has no comments: the file is the table and nothing else, as
        // the program reads it.
        systemfile::install_value(
            build.image,
            &SystemFile {
                path: TABLE.to_owned(),
                contents: text.clone(),
                because: "what atomos-reflect reflects, and between which networks (reflect)"
                    .to_owned(),
            },
        )?;
        for (word, name, description) in INSTANCES {
            systemd::install(build.image, ID, &unit(word, name, description))?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::net::Ipv4Addr;

    use atomos_config::reflection::{Pair, Reach};
    use atomos_config::schema::firewall::Protocol;
    use atomos_interface_name::InterfaceName;
    use atomos_modulekit::module::Error;
    use atomos_reflect::table::{self, Table};

    use super::{declared_at, held_to_the_reader, reach_of, tabled};

    /// What a refusal of the module's says.
    fn problem(refused: Error) -> String {
        match refused {
            Error::Unsupported { problem, .. } => problem,
            other => panic!("{}", atomos_error::said(&other)),
        }
    }

    /// A table of one network, `lan`, of `prefix`, and the pair within it
    /// that reaches a client, at `192.168.10.2`, at every port.
    fn within_lan(prefix: u8) -> Table {
        Table {
            search_port: atomos_config::openings::REFLECTOR_SEARCH_PORT,
            networks: vec![table::Network {
                name: InterfaceName::new("lan"),
                address: Ipv4Addr::new(192, 168, 10, 1),
                prefix,
                routers: Vec::new(),
            }],
            pairs: vec![table::Pair {
                announcer: "lan".to_owned(),
                listener: "lan".to_owned(),
                reach: vec![table::Reach {
                    host: Some(Ipv4Addr::new(192, 168, 10, 2)),
                    ports: table::Ports::Every,
                }],
            }],
        }
    }

    #[test]
    fn a_reach_is_written_as_the_program_reads_it_and_a_host_of_no_ipv4_address_is_refused() {
        // Technique: equivalence partitioning of a reach by its host -- none,
        // an IPv4 address, none of IPv4's (which a project's assembly never
        // lets through) -- and its ports, listed or every one. Oracle: the
        // table's form (decision 0284) and §6: a refusal names the host and
        // the pair.
        let listed = reach_of(
            Reach {
                host: Some("192.168.10.5".to_owned()),
                ports: Some(vec![(Protocol::Udp, 5353), (Protocol::Tcp, 631)]),
            },
            ("printers", "office"),
        )
        .expect("a reach");
        assert_eq!(listed.host, Some(Ipv4Addr::new(192, 168, 10, 5)));
        assert_eq!(
            listed.ports,
            table::Ports::Listed(BTreeSet::from([
                table::Port {
                    transport: table::Transport::Tcp,
                    number: 631,
                },
                table::Port {
                    transport: table::Transport::Udp,
                    number: 5353,
                },
            ]))
        );
        let every = reach_of(
            Reach {
                host: None,
                ports: None,
            },
            ("printers", "office"),
        )
        .expect("a reach");
        assert_eq!((every.host, every.ports), (None, table::Ports::Every));
        let refused = reach_of(
            Reach {
                host: Some("fe80::1".to_owned()),
                ports: None,
            },
            ("printers", "office"),
        )
        .expect_err("no IPv4 address");
        assert_eq!(
            problem(refused),
            "\"fe80::1\", reached from office on printers, is no IPv4 address"
        );
    }

    #[test]
    fn a_pair_whose_host_is_no_ipv4_address_makes_no_table() {
        // Technique: error guessing -- a pair the derivation never makes,
        // one of whose reaches is a host of no IPv4 address, after one that
        // is. Oracle: §6, the step refuses the whole table and names the
        // host and the pair, rather than writing a table without it.
        let pair = Pair {
            announcer: "printers".to_owned(),
            listener: "office".to_owned(),
            reach: vec![
                Reach {
                    host: Some("192.168.10.5".to_owned()),
                    ports: None,
                },
                Reach {
                    host: Some("fe80::1".to_owned()),
                    ports: None,
                },
            ],
            because: "a route from office to printers".to_owned(),
        };
        let refused = tabled(vec![pair], |_| Vec::new()).expect_err("no table");
        assert_eq!(
            problem(refused),
            "\"fe80::1\", reached from office on printers, is no IPv4 address"
        );
    }

    #[test]
    fn a_network_whose_name_is_no_interface_s_makes_no_table() {
        // Technique: error guessing -- a network the derivation never names
        // so, whose name a tool would read as an interface's index. Oracle:
        // the one reader of a network card's name, whose refusal the step
        // says with the name, rather than writing a table without it.
        let pair = Pair {
            announcer: "1234".to_owned(),
            listener: "1234".to_owned(),
            reach: vec![Reach {
                host: Some("192.168.10.5".to_owned()),
                ports: None,
            }],
            because: "a server on 1234".to_owned(),
        };
        let network = atomos_config::reflection::Reflected {
            name: "1234".to_owned(),
            address: [192, 168, 10, 1],
            prefix: 24,
            routers: Vec::new(),
            entered: atomos_config::error::Location { line: 1, column: 1 },
        };
        let refused = problem(tabled(vec![pair], |_| vec![network]).expect_err("no table"));
        assert!(
            refused.starts_with(
                "\"1234\", a network the reflector reflects on, is no interface's name: a number"
            ),
            "{refused}"
        );
    }

    #[test]
    fn a_table_the_program_would_refuse_is_refused_before_an_image_carries_it() {
        // Technique: boundary value of a network's prefix, 30 and 31 -- the
        // program reads 8 to 30. Oracle: the program's own reader, whose
        // refusal the module's names.
        let held = held_to_the_reader(within_lan(30)).expect("read as it is");
        assert_eq!(held, within_lan(30));
        let refused = problem(held_to_the_reader(within_lan(31)).expect_err("refused"));
        assert!(
            refused.starts_with("the reflector's table, as derived, is one it refuses: "),
            "{refused}"
        );
    }

    #[test]
    fn a_table_within_a_network_the_configuration_does_not_name_is_declared_nowhere() {
        // Technique: error guessing -- a table of a network the
        // configuration does not have, which the derivation never writes.
        // Oracle: §6, the step names where it is asked for -- here the
        // field alone, as no line of the configuration asks for it.
        let config = atomos_config::recommended::alone("gw.atomos.yaml", "gw", "")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let (field, location) = declared_at(&config, &within_lan(24));
        assert_eq!((field, location), ("networks.name", None));
    }
}
