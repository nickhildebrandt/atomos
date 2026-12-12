// SPDX-License-Identifier: Apache-2.0

//! `networks` — what this machine is on each network.
//!
//! [§5b]'s small face, and today only half of it. A network has two halves:
//! what is served *on* it, which is this module's business, and which socket
//! it *is*, which comes from outside the configuration and is
//! [Q-034](../../../docs/QUESTIONS.md). The first half needs no device, so it
//! is built; the second waits for the installer.
//!
//! What is built: a network this machine **provides** is served — DHCP with a
//! pool, a router, a resolver and a clock, and its subdomain answered
//! authoritatively. A network it merely **joins** gets nothing, and that is
//! the claim worth making: a DHCP server on somebody else's uplink breaks
//! their network and is invisible from ours.
//!
//! [§5b]: ../../../CONTRIBUTING.md

use std::fmt::Write as _;

use atomos_config::schema::networks::{Network, Role};
use atomos_config::schema::{Config, at};
use atomos_modulekit::build::Build;
use atomos_modulekit::effects::Place;
use atomos_modulekit::material::Generated;
use atomos_modulekit::module::{Error, Module};
use atomos_modulekit::step::Step;

use crate::dnsmasq::{self, Neighbour, Reservation, Served, Upstream};
use crate::systemfile::{self, SystemFile, SystemLink};
use crate::{apt, networkmanager};

/// The name the configuration and the build log use.
pub const ID: &str = "networks";

/// The units of the packages its steps install that start, as its steps run
/// them (Q-398): NetworkManager's three, and the resolver's.
const UNITS: [&str; 4] = [
    networkmanager::UNIT,
    networkmanager::ONLINE,
    networkmanager::DISPATCHER,
    dnsmasq::UNIT,
];

/// Where every program on the machine looks to resolve a name.
const RESOLVER: &str = "/etc/resolv.conf";

/// What it says on a machine that runs its own resolver.
///
/// `127.0.0.1` rather than one of the upstream resolvers: the machine's own
/// dnsmasq knows the names of the networks it serves, and a machine that asked
/// the upstream directly would be the one machine on its network that cannot
/// resolve its own.
const ASKS_ITSELF: &str = "\
# This machine provides a network, so it runs the resolver -- and it asks it.
# Where the resolver forwards to is the `dns` block of the configuration, and
# the names of the networks it serves are known here and nowhere upstream.
nameserver 127.0.0.1
";

/// What the inputs of the step that binds the networks start with: a file of a
/// profile, by its path.
const PROFILE: &str = "profile:";

/// Write the files that bind the networks to this machine's sockets, each with
/// the mode it was given: NetworkManager refuses a keyfile anybody else can
/// read.
fn bind(step: &Step, build: &mut Build<'_>) -> Result<(), Error> {
    let profiles = step
        .inputs
        .iter()
        .filter_map(|(key, value)| Some((key.strip_prefix(PROFILE)?, value)));
    for (path, value) in profiles {
        let (mode, contents) = value
            .split_once('\n')
            .and_then(|(mode, contents)| Some((u32::from_str_radix(mode, 8).ok()?, contents)))
            .ok_or_else(|| Error::Unsupported {
                module: ID,
                problem: format!(
                    "a profile for {path} with no mode, which the planner does not produce"
                ),
            })?;
        build
            .image
            .write(&format!("/{path}"), contents.as_bytes(), mode)
            .map_err(|source| Error::tree(ID, format!("writing /{path}"), source))?;
    }
    Ok(())
}

/// The step that installs the backend.
///
/// Who writes `/etc/resolv.conf` follows from the roles and from nothing else
/// (Q-053): a machine that provides a network runs the resolver and asks
/// itself, one that only joins takes what DHCP named. And `pppd` comes with it
/// where a network dials PPPoE (Q-112), and a wired network whose address is
/// written here keeps it while its cable is out. All three are in the step
/// because they decide what it writes.
fn backend(config: &Config) -> Step {
    let dials = config.networks.iter().any(Network::dials);
    let extra: &[&str] = if dials { networkmanager::DIALLING } else { &[] };
    apt::installing(
        Step::new(
            ID,
            if dials {
                "Install NetworkManager to manage the interfaces, and pppd to dial"
            } else {
                "Install NetworkManager to manage the interfaces"
            },
            crate::limits::INSTALLS,
        ),
        networkmanager::PACKAGES.iter().chain(extra).copied(),
    )
    .declared(
        "networks",
        config.networks.first().map(|network| at(&network.name)),
    )
    .with("backend", networkmanager::ID)
    .with("dials", if dials { "pppoe" } else { "nothing" })
    .with(
        "wireless",
        if config.networks.iter().any(|network| network.wifi.is_some()) {
            "declared"
        } else {
            "none"
        },
    )
    .with(
        "resolution",
        if serves_a_network(config) {
            "this machine"
        } else {
            "whoever answers"
        },
    )
    .with("addresses written", {
        let written: Vec<&str> = config
            .networks
            .iter()
            .filter(|network| network.written_address() && network.wifi.is_none())
            .map(|network| network.name.value.as_str())
            .collect();
        if written.is_empty() {
            "none".to_owned()
        } else {
            written.join(",")
        }
    })
}

/// What the backend step says of the machine.
///
/// # Errors
///
/// [`Error::Unsupported`], naming which of it is missing.
fn backend_of(step: &Step) -> Result<networkmanager::Backend, Error> {
    let said = |key: &str| step.inputs.get(key).map(String::as_str);
    Ok(networkmanager::Backend {
        resolution: match said("resolution") {
            Some("this machine") => networkmanager::Resolution::ThisMachine,
            Some("whoever answers") => networkmanager::Resolution::WhoeverAnswers,
            _ => return Err(missing("resolution")),
        },
        dials: match said("dials") {
            Some("pppoe") => true,
            Some("nothing") => false,
            _ => return Err(missing("dialling")),
        },
        wireless: match said("wireless") {
            Some("declared") => true,
            Some("none") => false,
            _ => return Err(missing("wireless")),
        },
        written: match said("addresses written") {
            Some("none") => Vec::new(),
            Some(names) => names.split(',').map(str::to_owned).collect(),
            None => return Err(missing("addresses written")),
        },
    })
}

/// A step that lacks `what`, which the planner does not produce.
fn missing(what: &str) -> Error {
    Error::Unsupported {
        module: ID,
        problem: format!("a step with no {what} in it, which the planner does not produce"),
    }
}

/// Whether this machine serves a network of its own.
fn serves_a_network(config: &Config) -> bool {
    config
        .networks
        .iter()
        .any(|network| network.role.value == Role::Provider)
}

/// The step that says where this machine asks about names it does not
/// serve, and what it checks of the answers before it passes them on.
fn forwarding(block: &atomos_config::Spanned<atomos_config::schema::dns::Dns>) -> Step {
    let resolvers: Vec<&str> = block
        .value
        .upstream
        .iter()
        .map(|resolver| resolver.value.as_str())
        .collect();
    apt::installing(
        Step::new(
            ID,
            format!(
                "Configure DNS forwarding (dnsmasq): {}",
                resolvers.join(", ")
            ),
            crate::limits::INSTALLS,
        ),
        dnsmasq::PACKAGES.iter().copied(),
    )
    .with("upstream", resolvers.join(" "))
    .with(
        "rebinding",
        if block.value.asks_only_the_internet() {
            "refused"
        } else {
            "allowed"
        },
    )
    .with(
        "dnssec",
        if block.value.validates() {
            "checked"
        } else {
            "off"
        },
    )
    .declared("dns", at(block))
}

/// The same step on a machine that serves networks and has no way out
/// (Q-268): nobody to ask, so its own names answered and every other refused
/// at once -- not asked of a resolver nothing reaches, which every query
/// would wait for.
fn alone() -> Step {
    apt::installing(
        Step::new(
            ID,
            "Configure DNS for this machine's own names alone (dnsmasq): it has no way out",
            crate::limits::INSTALLS,
        ),
        dnsmasq::PACKAGES.iter().copied(),
    )
    .with("upstream", String::new())
    .with("rebinding", "allowed")
    .with("dnssec", "checked")
}

/// Where the kernel is told to leave a way out whose cable is out aside
/// (Q-272): beside the hardening's own settings, applied to each interface
/// as it appears.
const SYSCTL: &str = "/etc/sysctl.d/70-atomos-ways-out.conf";

/// The input of the step that orders several ways out: their names, the
/// first first.
const WAYS_OUT: &str = "ways_out";

/// The step that orders several ways out (Q-272, multi-WAN): each one's
/// default route is at the metric its priority derives, in its profile,
/// and a way out whose cable is out is left off the routes at once -- the
/// kernel's `ignore_routes_with_linkdown` -- though it keeps its address,
/// as a fixed one does (`ignore-carrier`), so that the next is taken; and
/// taken again when the cable is back.
fn ordered(config: &Config) -> Step {
    let ways: Vec<&str> = config
        .ways_out()
        .iter()
        .map(|network| network.name.value.as_str())
        .collect();
    Step::new(
        ID,
        format!("Order the ways out: {}", ways.join(", then ")),
        crate::limits::WRITES,
    )
    .reads_nothing()
    .writes(Place::path(SYSCTL))
    .declared(
        "networks",
        config
            .ways_out()
            .first()
            .and_then(|first| first.priority.as_ref())
            .map(at),
    )
    .with(WAYS_OUT, ways.join(" "))
}

/// Write the sysctl drop-in for the ways out the step names, apart by
/// spaces.
fn leave_aside_when_down(build: &mut Build<'_>, ways: &str) -> Result<(), Error> {
    systemfile::install(
        build.image,
        &SystemFile {
            path: SYSCTL.to_owned(),
            contents: linkdown(ways.split_whitespace()),
            because: "a way out whose cable is out is left aside for the next (Q-272)".to_owned(),
        },
    )
}

/// The sysctl drop-in that leaves a way out whose cable is out aside, for
/// each of `ways`.
fn linkdown<'a>(ways: impl Iterator<Item = &'a str>) -> String {
    let mut out = String::from(
        "# Written by atomos: of several ways out (Q-272), one whose cable is out is\n\
         # left off the routes at once, though it keeps its address, and the next\n\
         # is taken; with the cable back, it is taken again.\n",
    );
    for way in ways {
        let _ = writeln!(out, "net.ipv4.conf.{way}.ignore_routes_with_linkdown = 1");
    }
    out
}

/// The module.
#[derive(Debug)]
pub struct Networks;

/// The project's other machines on a served network, as its step holds
/// them: a line each, its name and its address, or `-` for one it takes by
/// DHCP.
fn told(network: &Network) -> String {
    network
        .neighbours
        .iter()
        .map(|neighbour| format!("{} {}", neighbour.name, neighbour.address().unwrap_or("-")))
        .collect::<Vec<_>>()
        .join("\n")
}

/// One neighbour as the serving step holds it: its name, and its address or
/// `-` -- its whole name aliased here unless it is one of `before`, whose
/// whole name a network served before this one points at its lease.
fn neighbour(line: &str, before: &[&str]) -> Option<Neighbour> {
    let (name, address) = line.split_once(' ')?;
    Some(Neighbour {
        name: name.to_owned(),
        address: (address != "-").then(|| address.to_owned()),
        aliased: !before.contains(&name),
    })
}

/// Where the machine asks about names it does not serve, as the step that
/// says so carries it.
fn upstream(step: &Step, resolvers: &str) -> Upstream {
    Upstream {
        resolvers: resolvers
            .split(' ')
            .filter(|resolver| !resolver.is_empty())
            .map(str::to_owned)
            .collect(),
        refuse_rebinding: step.inputs.get("rebinding").map(String::as_str) == Some("refused"),
        validate: step.inputs.get("dnssec").map(String::as_str) != Some("off"),
    }
}

impl Module for Networks {
    fn id(&self) -> &'static str {
        ID
    }

    fn cache_epoch(&self) -> u64 {
        crate::epochs::of(ID)
    }

    fn installs_packages(&self) -> bool {
        crate::epochs::installs(ID)
    }

    fn after(&self) -> &'static [&'static str] {
        // The conventions it writes through have to be registered, or the
        // declaration that this module calls them is only a comment. Where its
        // steps run is worked out from what they read and write (Q-106).
        &[dnsmasq::ID, networkmanager::ID, apt::ID]
    }

    /// NetworkManager's units, and the resolver's, which its steps run
    /// (Q-398).
    fn package_units(&self) -> &'static [&'static str] {
        &UNITS
    }

    fn steps(&self, config: &Config, _generated: &Generated) -> Result<Vec<Step>, Error> {
        let mut steps: Vec<Step> = Vec::new();

        // The backend first, because everything else on a network needs
        // something to own the interfaces -- and one step for the machine
        // rather than one per network, since a second network does not install
        // it again.
        if !config.networks.is_empty() {
            steps.push(backend(config));
        }

        // Where this machine asks is one fact about the machine, so it is one
        // step -- and it comes first, because a served network whose resolver
        // has nowhere to forward to is a network that answers only for the
        // names it already knows.
        if let Some(block) = &config.dns {
            steps.push(forwarding(block));
        } else if serves_a_network(config) {
            steps.push(alone());
        }

        // Every network it serves is under the instance's domain, which a
        // machine that serves one has (Q-278): one without serves none.
        if let Some(domain) = &config.domain {
            // The neighbours whose whole name a served network before the
            // next one points at its lease already.
            let mut aliased = std::collections::BTreeSet::new();
            steps.extend(
                config
                    .networks
                    .iter()
                    .filter(|network| network.role.value == Role::Provider)
                    .map(|network| {
                        // One step per served network, so that adding a second one
                        // does not redo the first.
                        let mut step = Step::new(
                            ID,
                            format!("Configure DHCP and DNS for network {}", network.name.value),
                            crate::limits::WRITES,
                        )
                        .reads_nothing()
                        .writes(Place::path(dnsmasq::served_file(&network.name.value)))
                        .declared("networks", at(&network.name))
                        .with("network", &network.name.value)
                        .with("address", &network.address.value)
                        .with("host", config.hostname_or_default());

                        if let Some(dhcp) = &network.dhcp {
                            step = step.with("pool", &dhcp.range.value);
                        }
                        // Its peers, where a WireGuard access joins it beside
                        // the wire, ask the same resolver.
                        if let Some(tunnel) = config.beside(network) {
                            step = step.with("tunnel", tunnel);
                        }
                        // A client whose address was written down in a firewall
                        // rule keeps that address: a rule naming an address DHCP
                        // might hand to somebody else protects a machine nobody
                        // meant.
                        let reserved = reservations(config, &network.name.value);
                        if !reserved.is_empty() {
                            step = step.with("reserved", reserved.join(" "));
                        }
                        // The subdomain is a name under the instance's domain, and it
                        // is one name: neither half means anything alone.
                        if let Some(subdomain) = &network.subdomain {
                            step = step
                                .with("domain", format!("{}.{}", subdomain.value, domain.value));
                        }
                        // And the machine's whole name, answered with the address
                        // it has here as its short name is.
                        step = step.with("instance", &domain.value);
                        step = step.with(
                            "full_name",
                            format!("{}.{}", config.hostname_or_default(), domain.value),
                        );
                        // The other machines of the project on it.
                        if !network.neighbours.is_empty() {
                            step = step.with("neighbours", told(network));
                        }
                        // An alias is one name's for every network dnsmasq
                        // serves, and a second one for the same name is a
                        // resolver that does not start: the whole name of one
                        // that leases on two of them is pointed at its lease
                        // on the first.
                        let before: Vec<&str> = network
                            .neighbours
                            .iter()
                            .filter(|neighbour| neighbour.address().is_none())
                            .map(|neighbour| neighbour.name.as_str())
                            .filter(|name| !aliased.insert(*name))
                            .collect();
                        if !before.is_empty() {
                            step = step.with("aliased_before", before.join(" "));
                        }
                        step
                    }),
            );
        }

        // Several ways out (Q-272): one whose cable is out left off the
        // routes at once, so that the next is taken.
        if config.multi_wan() {
            steps.push(ordered(config));
        }

        // Which socket each network is on, when the build is for one machine
        // whose wiring it was given (Q-052): the profiles the installer would
        // write, written now. Each one is in the step, so a changed binding
        // is a changed key -- and with no network, there is nothing to bind.
        if let Some(machine) = config
            .machine
            .as_ref()
            .filter(|machine| !machine.profiles.is_empty())
        {
            steps.push(
                machine
                    .profiles
                    .iter()
                    .fold(
                        Step::new(
                            ID,
                            format!("Bind networks to the interfaces of {}", machine.hostname),
                            crate::limits::WRITES,
                        )
                        .reads_nothing(),
                        |step, file| {
                            step.writes(Place::path(&file.path)).with(
                                format!("{PROFILE}{}", file.path),
                                format!("{:o}\n{}", file.mode, file.contents),
                            )
                        },
                    )
                    .declared("networks", config.networks.first().map(|n| at(&n.name))),
            );
        }
        Ok(steps)
    }

    fn run(&self, step: &Step, build: &mut Build<'_>) -> Result<(), Error> {
        // The step that binds the networks to one machine's sockets.
        if step.inputs.keys().any(|key| key.starts_with(PROFILE)) {
            return bind(step, build);
        }
        // The step that installs the backend, which names no network either.
        if step.inputs.contains_key("backend") {
            let backend = backend_of(step)?;
            let resolution = backend.resolution;
            networkmanager::own_the_interfaces(build, &backend)?;

            // And the other half of the same decision. A machine that runs the
            // resolver asks it on the loopback, which means dnsmasq has to be
            // listening there and the file has to say so.
            if resolution == networkmanager::Resolution::ThisMachine {
                dnsmasq::answer_on_the_loopback(build)?;
                return systemfile::install(
                    build.image,
                    &SystemFile {
                        path: RESOLVER.to_owned(),
                        contents: ASKS_ITSELF.to_owned(),
                        because: "this machine provides a network, so it runs the resolver \
                                  (Q-053)"
                            .to_owned(),
                    },
                );
            }
            // A machine that only joins networks asks whoever its networks
            // name, and NetworkManager writes that into a file of its own
            // under /run: the machine's resolver file is a link to it, made
            // here, so that NetworkManager never has to write into /etc --
            // which its confinement does not let it (Q-091). The base image's
            // file is no package's, and is replaced on purpose.
            return systemfile::replace(
                build.image,
                &SystemLink {
                    path: RESOLVER.to_owned(),
                    target: "../run/NetworkManager/resolv.conf".to_owned(),
                    because: "this machine joins networks and asks whoever answers on them \
                              (Q-053)"
                        .to_owned(),
                },
            );
        }

        // The step that orders several ways out, which names no network it
        // serves.
        if let Some(ways) = step.inputs.get(WAYS_OUT) {
            return leave_aside_when_down(build, ways);
        }

        // The step that says where to ask, which names no network.
        if let Some(resolvers) = step.inputs.get("upstream") {
            return dnsmasq::ask(build, &upstream(step, resolvers));
        }

        let network = step
            .inputs
            .get("network")
            .ok_or_else(|| missing("network"))?;
        let address = step
            .inputs
            .get("address")
            .ok_or_else(|| missing("address"))?;
        let host = step.inputs.get("host").ok_or_else(|| missing("host"))?;
        let instance = step
            .inputs
            .get("instance")
            .ok_or_else(|| missing("instance"))?;
        let full_name = step
            .inputs
            .get("full_name")
            .ok_or_else(|| missing("full_name"))?;
        // The check step refused a served network whose address is not one.
        let subnet = atomos_config::schema::networks::subnet(address).unwrap_or_default();

        dnsmasq::serve(
            build,
            &Served {
                subnet,
                host: host.clone(),
                network: network.clone(),
                // The address the configuration gave, without its prefix
                // length: what a client is told is where to send packets, not
                // how large the network is.
                address: address.split('/').next().unwrap_or(address).to_owned(),
                pool: step.inputs.get("pool").and_then(|range| {
                    let (first, last) = range.split_once('-')?;
                    Some((first.to_owned(), last.to_owned()))
                }),
                domain: step.inputs.get("domain").cloned(),
                instance: instance.clone(),
                full_name: full_name.clone(),
                tunnel: step.inputs.get("tunnel").cloned(),
                neighbours: step.inputs.get("neighbours").map_or_default(|told| {
                    let before: Vec<&str> = step
                        .inputs
                        .get("aliased_before")
                        .map_or_default(|before| before.split(' ').collect());
                    told.lines()
                        .filter_map(|line| neighbour(line, &before))
                        .collect()
                }),
                reserved: step.inputs.get("reserved").map_or_default(|written| {
                    written
                        .split(' ')
                        .filter_map(|pair| {
                            let (mac, address) = pair.split_once('=')?;
                            Some(Reservation {
                                mac: mac.to_owned(),
                                address: address.to_owned(),
                            })
                        })
                        .collect()
                }),
            },
        )
    }
}

/// The clients on one network whose address was written down, as
/// `<mac>=<address>` pairs.
///
/// From the firewall's groups, because that is where a client's address is
/// written: this module does not invent a second place to say it (§11c).
fn reservations(config: &Config, network: &str) -> Vec<String> {
    // Once each: a machine in two groups is one reservation, which dnsmasq
    // would refuse to start on twice.
    config
        .firewall
        .groups
        .iter()
        .filter(|group| group.network.value == network)
        .flat_map(|group| &group.clients)
        .filter_map(|client| {
            let mac = client.mac.as_ref()?;
            Some(format!("{}={}", mac.value, client.address.value))
        })
        .collect::<std::collections::BTreeSet<String>>()
        .into_iter()
        .collect()
}
