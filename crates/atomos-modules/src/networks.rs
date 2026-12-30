// SPDX-License-Identifier: Apache-2.0

//! `networks` — what this machine is on each network.
//!
//! [§5b]'s small face, and today only half of it. A network has two halves:
//! what is served *on* it, which is this module's business, and which socket
//! it *is*, which comes from outside the configuration and is
//! [Q-034](../../../docs/QUESTIONS.md). The first half needs no device, so it
//! is built; the second waits for the installer.
//!
//! What is built: a network this machine **provides** is served — names by
//! [`crate::unbound`], and where it has a pool, addresses by [`crate::kea`],
//! with a router, a resolver and a clock, and its subdomain answered
//! authoritatively. A network it merely **joins** gets nothing, and that is
//! the claim worth making: a DHCP server on somebody else's uplink breaks
//! their network and is invisible from ours.
//!
//! One thing is built for a network it joins: where a machine of its
//! project provides it and keeps its clients apart (Q-492), the agent
//! observes it for a device that reaches this machine directly, past the
//! provider -- `atomos-node observe-isolation`, its settings and its unit
//! ([`observer`], roadmap M5.74). It reads the kernel's neighbour table and
//! says what it finds; it changes nothing on the network.
//!
//! And one for a way out a lease numbers, where a tunnel of the project
//! carries anything: the agent observes it for a network that overlaps
//! what a tunnel carries -- `atomos-node observe-overlap`, its settings and
//! its unit ([`overlap_observer`], attack-r7-1). The tunnel's prefixes stay
//! first; the overlap is said, with what to change, and nothing is
//! repaired.
//!
//! [§5b]: ../../../CONTRIBUTING.md

use atomos_composition::ResourceKind;
use atomos_config::machine::Subsystem;
use atomos_config::schema::dns::{Forwarding, Resolution};
use atomos_config::schema::networks::{Network, Role, Served};
use atomos_config::schema::{Config, at};
use atomos_interface_name::InterfaceName;
use atomos_modulekit::build::Build;
use atomos_modulekit::declare::Accounts;
use atomos_modulekit::effects::Place;
use atomos_modulekit::material::Generated;
use atomos_modulekit::module::{Error, Legacy, Module, ModuleId, Runs};
use atomos_modulekit::step::Step;
use atomos_objects::KernelDirectory;

use crate::kea::{self, Member, Pooled};
use crate::systemfile::{self, SystemFile, SystemLink};
use crate::unbound::{self, Listener, Neighbour, Resolvers, Root, Upstream};
use crate::{account, apt, networkmanager, subsystem, systemd};

/// The name the configuration and the build log use.
pub const ID: ModuleId = ModuleId::new("networks");

/// The units of the packages its steps install that start, as its steps run
/// them (Q-398): NetworkManager's two and the DHCP server's. The resolver's
/// is atomos's own ([`unbound::unit`]), and Debian's is not unpacked; nor is
/// NetworkManager's script runner
/// ([`atomos_config::expectations::DISPATCHER_NOT_UNPACKED`]).
const UNITS: [&str; 3] = [networkmanager::UNIT, networkmanager::ONLINE, kea::UNIT];

/// Where every program on the machine looks to resolve a name.
const RESOLVER: &str = "/etc/resolv.conf";

/// What it says on a machine that runs its own resolver.
///
/// `127.0.0.1` rather than one of the upstream resolvers: the machine's own
/// Unbound knows the names of the networks it serves, and a machine that
/// asked the upstream directly would be the one machine on its network that
/// cannot resolve its own -- and would ask it as Unbound does not: in the
/// clear, and with no answer's signatures checked.
const ASKS_ITSELF: &str = "\
# This machine runs its own resolver, and asks it. Where that resolver
# forwards to, and how, is the `dns` block of the configuration; the names
# of the networks this machine serves, where it serves any, are known there
# and nowhere upstream.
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
/// Who writes `/etc/resolv.conf` follows from where the machine asks about
/// names, its one derived answer ([`Config::resolution`], Q-053): a machine
/// that runs its own resolver asks itself, any other takes what its
/// networks name, which the backend writes. And `pppd` comes with it
/// where a network dials PPPoE (Q-112), and a wired network whose address is
/// written here keeps it while its cable is out. All three are in the step
/// because they decide what it writes.
fn backend(config: &Config) -> Step {
    match Subsystem::of(config) {
        Subsystem::NetworkManager => managed_by_networkmanager(config),
        Subsystem::AtomosNetworkManager => managed_by_the_atomos_network_manager(config),
    }
}

/// [`backend`] on a machine NetworkManager manages.
fn managed_by_networkmanager(config: &Config) -> Step {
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
    .with("backend", networkmanager::ID.word())
    .with("dials", if dials { "pppoe" } else { "nothing" })
    .with(
        "wireless",
        if config.networks.iter().any(|network| network.wifi.is_some()) {
            "declared"
        } else {
            "none"
        },
    )
    .with("resolution", resolution(config))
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

/// [`backend`] on a machine the atomos Network Manager manages (decision
/// 0338): its account, its unit and the bonding driver's option, written,
/// and `ip` installed ([`subsystem::PACKAGES`]) -- the program being the
/// build's to lay -- and the resolver's file, which follows from the roles
/// as it does under NetworkManager.
fn managed_by_the_atomos_network_manager(config: &Config) -> Step {
    // Installing writes anywhere in the image (dpkg's own files with
    // the package's), the account, the unit and the option among it.
    apt::installing(
        Step::new(
            ID,
            "Install the atomos Network Manager to manage the interfaces",
            crate::limits::INSTALLS,
        ),
        subsystem::PACKAGES.iter().copied(),
    )
    .declared(
        "networks",
        config.networks.first().map(|network| at(&network.name)),
    )
    .with("backend", ATOMOS_NETWORK_MANAGER)
    .with("resolution", resolution(config))
}

/// The word the backend step names the atomos Network Manager by.
const ATOMOS_NETWORK_MANAGER: &str = "atomos-network-manager";

/// Who answers this machine's questions about names, in the backend step's
/// words (Q-053): this machine, which runs the resolver, or whoever its
/// networks name.
fn resolution(config: &Config) -> &'static str {
    match config.resolution() {
        Resolution::Local(_) => "this machine",
        Resolution::Assigned | Resolution::Absent => "whoever answers",
    }
}

/// What the backend step says of the machine.
///
/// # Errors
///
/// [`Error::Unsupported`], naming which of it is missing.
fn backend_of(step: &Step) -> Result<networkmanager::Backend, Error> {
    let said = |key: &str| step.inputs.get(key).map(String::as_str);
    Ok(networkmanager::Backend {
        resolution: resolution_of(step)?,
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

/// Who answers the machine's questions about names, as the backend step
/// says it ([`resolution`]).
///
/// # Errors
///
/// [`Error::Unsupported`] for a step that says none.
fn resolution_of(step: &Step) -> Result<networkmanager::Resolution, Error> {
    match step.inputs.get("resolution").map(String::as_str) {
        Some("this machine") => Ok(networkmanager::Resolution::ThisMachine),
        Some("whoever answers") => Ok(networkmanager::Resolution::WhoeverAnswers),
        _ => Err(missing("resolution")),
    }
}

/// A step that lacks `what`, which the planner does not produce.
fn missing(what: &str) -> Error {
    Error::Unsupported {
        module: ID,
        problem: format!("a step with no {what} in it, which the planner does not produce"),
    }
}

/// The networks this machine serves with a pool, in the order written.
fn pooled(config: &Config) -> Vec<&Network> {
    config
        .networks
        .iter()
        .filter(|network| network.serves(Served::Dhcp))
        .collect()
}

/// The step that says where this machine asks about names it does not
/// serve, and what it checks of the answers before it passes them on.
fn forwarding(block: &atomos_yaml::Spanned<atomos_config::schema::dns::Dns>) -> Step {
    // The name the resolvers prove, written or following from resolvers
    // atomos knows: none only where `tls_name: none` asks in the clear.
    let resolvers = Resolvers::of(&block.value);
    let step = resolvers.told(apt::installing(
        Step::new(
            ID,
            format!(
                "Configure DNS forwarding (Unbound){}: {}",
                if resolvers.tls.is_some() {
                    " over TLS"
                } else {
                    ""
                },
                resolvers.addresses.join(", ")
            ),
            crate::limits::INSTALLS,
        ),
        unbound::PACKAGES.iter().copied(),
    ));
    step.with(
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
    Resolvers::default().told(
        apt::installing(
            Step::new(
                ID,
                "Configure DNS for this machine's own names alone (Unbound): it has no way out",
                crate::limits::INSTALLS,
            ),
            unbound::PACKAGES.iter().copied(),
        )
        .with("rebinding", "allowed")
        .with("dnssec", "checked"),
    )
}

/// The same step on a machine that names no resolvers and runs no network,
/// on networks machines of its project run (Q-634): every name asked of
/// their resolvers, over TLS under their names, each answer checked.
fn of_the_projects_resolvers(config: &Config) -> Step {
    let resolvers = config.project_resolvers();
    Resolvers::default().told(
        apt::installing(
            Step::new(
                ID,
                format!(
                    "Configure DNS forwarding (Unbound) over TLS to the project's resolvers: {}",
                    resolvers
                        .iter()
                        .map(|resolver| resolver.name.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
                crate::limits::INSTALLS,
            ),
            unbound::PACKAGES.iter().copied(),
        )
        .with(ROOTS_OF_THE_PROJECT, asked(&resolvers))
        .with("rebinding", "allowed")
        .with("dnssec", "checked"),
    )
}

/// The input of the resolver's step that names the project's zones, a line
/// each: the zone, then the resolvers that answer it, each its address and
/// its name apart by a space ([`asked`]), apart by spaces.
const PROJECT: &str = "project";

/// The input of the resolver's step that names the project's resolvers it
/// asks every name of ([`of_the_projects_resolvers`]), as [`asked`] says
/// them.
const ROOTS_OF_THE_PROJECT: &str = "project_resolvers";

/// The input of the resolver's step that names the names its certificate
/// for DNS over TLS is issued for, apart by commas, where it serves it.
const SERVED_OVER_TLS: &str = "served_over_tls";

/// The input of the resolver's step that names the addresses DNS over TLS
/// is served on, apart by spaces, where it is served.
const SERVED_ON: &str = "served_on";

/// The input of the resolver's step that names the networks DNS over TLS
/// is served to, as subnets apart by spaces, where it is served.
const SERVED_TO: &str = "served_to";

/// The input of the resolver's step that names the vault entry of the
/// machine's issuing intermediate (Q-485), which the keyring issues the
/// certificate for DNS over TLS from, where it is served.
const SERVED_ISSUING: &str = "served_issuing";

/// The input of the resolver's step that says the image holds the
/// project's root, which the trust module puts in.
const PROJECT_ROOT: &str = "project_root";

/// `resolvers`, each its address and its name apart by a space, apart by
/// spaces: `192.168.10.1 gw.lan.example.com`.
fn asked(resolvers: &[atomos_config::schema::dns::ProjectResolver]) -> String {
    resolvers
        .iter()
        .map(|resolver| format!("{} {}", resolver.address, resolver.name))
        .collect::<Vec<_>>()
        .join(" ")
}

/// The resolvers [`asked`] said, read back; none where a resolver's name
/// is missing, which no step the planner writes lacks.
fn read_asked(said: &str) -> Option<Vec<atomos_config::schema::dns::ProjectResolver>> {
    let words: Vec<&str> = said.split(' ').filter(|word| !word.is_empty()).collect();
    words
        .chunks(2)
        .map(|pair| match pair {
            [address, name] => Some(atomos_config::schema::dns::ProjectResolver {
                address: (*address).to_owned(),
                name: (*name).to_owned(),
            }),
            _ => None,
        })
        .collect()
}

/// Whether the machine's own resolver serves DNS over TLS through its
/// front (`unbound::FRONT_UNIT`, Q-634): a resolver of its own runs, and
/// the DNS of networks it runs is served -- the condition of the
/// resolver's step's [`SERVED_OVER_TLS`] ([`of_the_project`]) and of the
/// front's account (roadmap M3.207).
fn front_served(config: &Config) -> bool {
    matches!(config.resolution(), Resolution::Local(_))
        && atomos_config::schema::dns::served_names(config).is_some()
}

/// The resolver's `step`, told the zones of the project's names it asks
/// the project's resolvers for ([`Config::project_zones`]), where it asks
/// any; and, where it serves the DNS of networks it runs, the names it
/// serves DNS over TLS under, on its addresses there and to those networks
/// (Q-634), and the intermediate its certificate is issued from where the
/// machine carries one for its clock -- which the configuration refuses a
/// machine that serves DNS over TLS not to (decision 0392 point 2, as
/// amended 2027-01-01).
fn of_the_project(step: Step, config: &Config) -> Step {
    let step = match atomos_config::schema::dns::served_names(config) {
        Some(names) => {
            let step = step
                .with(SERVED_OVER_TLS, names.join(","))
                .with(
                    SERVED_ON,
                    atomos_config::schema::dns::served_addresses(config).join(" "),
                )
                .with(
                    SERVED_TO,
                    atomos_config::schema::dns::served_networks(config).join(" "),
                );
            if atomos_config::schema::vault::carries_issuing(config) {
                step.with(
                    SERVED_ISSUING,
                    atomos_config::schema::vault::issuing_entry(&config.name.value),
                )
            } else {
                step
            }
        }
        None => step,
    };
    let step = if config
        .trust
        .as_ref()
        .is_some_and(|trust| trust.root.is_some())
    {
        step.with(PROJECT_ROOT, atomos_config::project::Trust::FILE)
    } else {
        step
    };
    let zones = config.project_zones();
    if zones.is_empty() {
        return step;
    }
    step.with(
        PROJECT,
        zones
            .iter()
            .map(|zone| format!("{} {}", zone.zone, asked(&zone.resolvers)))
            .collect::<Vec<_>>()
            .join("\n"),
    )
}

/// The input of the step that hands addresses out: the networks, by name,
/// apart by spaces.
const POOLED: &str = "pooled";

/// The input of that step that names, of those networks, the ones whose
/// leases atomos's resolver answers by name (decision 0076): its DNS served
/// there (roadmap M3.172).
const NAMED: &str = "named";

/// The input of a served network's step that says what atomos serves on
/// it, each service by its word, apart by spaces ([`Network::served`]).
const SERVED: &str = "served";

/// The input of a served network's step that names the resolvers its
/// clients are told where atomos's own does not serve it: the project's
/// machines there whose service speaks DNS, by their addresses, apart by
/// spaces (roadmap M3.172).
const RESOLVERS: &str = "resolvers";

/// The step that hands addresses out on every network this machine serves
/// with a pool: one for the machine, since Kea is one server for all of
/// them, which each network's own step adds its part to.
fn handing_out(config: &Config, domain: &str, networks: &[&Network]) -> Step {
    let names: Vec<&str> = networks
        .iter()
        .map(|network| network.name.value.as_str())
        .collect();
    // On a member of a pair, each pooled network's failover with its partner
    // (decision 0128), a line each: its certificate for the member's own
    // name under the instance's domain, which the pair's authority vouches
    // for -- though the partner's server checks no name, only the authority.
    let failovers: Vec<String> = config
        .pair
        .iter()
        .flat_map(|pair| {
            config.failovers().map(move |shared| {
                [
                    shared.network.as_str(),
                    config.host_name(),
                    pair.partner.as_str(),
                    pair.member.word(),
                    shared.own.as_str(),
                    shared.partner.as_str(),
                    &atomos_config::schema::vault::pair_authority_entry(&pair.name),
                    &format!("{}.{domain}", config.host_name()),
                ]
                .join(" ")
            })
        })
        .collect();
    let step = apt::installing(
        Step::new(
            ID,
            format!("Configure DHCP (Kea) on: {}", names.join(", ")),
            crate::limits::INSTALLS,
        ),
        kea::PACKAGES.iter().copied(),
    )
    .declared(
        "networks",
        networks
            .first()
            .and_then(|network| network.dhcp.as_ref())
            .map(|dhcp| at(&dhcp.range)),
    )
    .with(POOLED, names.join(" "))
    .with(
        NAMED,
        networks
            .iter()
            .filter(|network| network.serves(Served::Dns))
            .map(|network| network.name.value.as_str())
            .collect::<Vec<_>>()
            .join(" "),
    );
    if failovers.is_empty() {
        step
    } else {
        step.with(FAILOVER, failovers.join("\n"))
    }
}

/// The input of the step that hands addresses out that says, on a member of
/// a router pair, each pooled network's failover (decision 0128): a line
/// each, of the network, the member, its partner, the member's letter, both
/// members' addresses there, the pair's authority and the certificate's
/// name, apart by spaces.
const FAILOVER: &str = "failover";

/// The failovers [`FAILOVER`] says.
fn failovers(said: &str) -> Result<Vec<kea::Failover>, Error> {
    said.lines()
        .map(|line| {
            let fields: Vec<&str> = line.split(' ').collect();
            let [
                network,
                member,
                partner,
                letter,
                own,
                partner_address,
                authority,
                name,
            ] = fields.as_slice()
            else {
                return Err(missing(FAILOVER));
            };
            // Which member it is, and nothing else: a letter of neither is
            // no member to guess the role of. The one that does not stand
            // by is Kea's primary.
            let Some(primary) = atomos_config::project::Member::BOTH
                .into_iter()
                .find(|both| both.word() == *letter)
                .map(|both| !both.stands_by())
            else {
                return Err(missing(FAILOVER));
            };
            Ok(kea::Failover {
                network: (*network).to_owned(),
                member: (*member).to_owned(),
                partner: (*partner).to_owned(),
                primary,
                own: (*own).to_owned(),
                partner_address: (*partner_address).to_owned(),
                authority: (*authority).to_owned(),
                names: vec![(*name).to_owned()],
            })
        })
        .collect()
}

/// One served network's step, so that adding a second one does not redo the
/// first. `aliased` holds the neighbours whose whole name a network before
/// this one answers already.
fn serving<'a>(
    config: &'a Config,
    network: &'a Network,
    domain: &str,
    aliased: &mut std::collections::BTreeSet<&'a str>,
) -> Step {
    // One step per served network, so that adding a second one
    // does not redo the first.
    let served = network.served();
    let said: Vec<&str> = [(Served::Dhcp, "DHCP"), (Served::Dns, "DNS")]
        .into_iter()
        .filter(|(service, _)| served.contains(service))
        .map(|(_, said)| said)
        .collect();
    let mut step = Step::new(
        ID,
        format!(
            "Configure {} for network {}",
            said.join(" and "),
            network.name.value
        ),
        crate::limits::WRITES,
    )
    .reads_nothing()
    .declared("networks", at(&network.name))
    .with("network", &network.name.value)
    .with("address", network.address.value.to_string())
    .with("host", config.host_name())
    .with(
        SERVED,
        served
            .iter()
            .map(|service| service.word())
            .collect::<Vec<_>>()
            .join(" "),
    );
    if served.contains(&Served::Dns) {
        step = step.writes(Place::path(unbound::served_file(&network.name.value)));
    }
    // Where atomos's resolver does not serve it, the project's own that do
    // (roadmap M3.172), this machine's first: what its clients are told to
    // ask.
    let own = config
        .answers_on(Served::Dns.word(), &network.name.value)
        .then(|| {
            network
                .address
                .value
                .fixed()
                .map(|fixed| fixed.host().to_string())
        })
        .flatten();
    let resolvers: Vec<String> = own
        .into_iter()
        .chain(
            network
                .neighbours
                .iter()
                .filter(|neighbour| neighbour.resolves)
                .filter_map(atomos_config::project::Neighbour::address)
                .map(str::to_owned),
        )
        .collect();
    if !served.contains(&Served::Dns) && !resolvers.is_empty() {
        step = step.with(RESOLVERS, resolvers.join(" "));
    }
    // A pair's network: its virtual address, what its clients are told, and
    // the pair's name, which it answers to (decision 0128).
    if let Some((pair, shared)) = config
        .pair
        .as_ref()
        .and_then(|pair| pair.on(&network.name.value).map(|shared| (pair, shared)))
    {
        step = step
            .with("virtual", &shared.address)
            .with("pair", &pair.name);
    }

    if let Some(dhcp) = &network.dhcp {
        step = step.with("pool", &dhcp.range.value).writes(Place::path(
            atomos_config::expectations::kea_subnet_file(&network.name.value),
        ));
    }
    // The subdomain is a name under the instance's domain, and it
    // is one name: neither half means anything alone. A network that hands
    // addresses out has one whether it declares it or not -- its name -- so
    // that no client's name is directly under the instance's domain, where
    // it could be a public one (decision 0076).
    let own = network.names_domain(domain);
    if let Some(own) = &own {
        step = step.with("domain", own);
    }
    // And the machine's whole name, answered with the address
    // it has here as its short name is.
    step = step.with("instance", domain);
    step = step.with("full_name", format!("{}.{}", config.host_name(), domain));
    // The other machines of the project on it.
    if !network.neighbours.is_empty() {
        step = step.with("neighbours", told(network));
    }
    // A name is one address's: the whole name of one that
    // leases on two of them is its lease's on the first.
    let before: Vec<&str> = network
        .neighbours
        .iter()
        .filter(|neighbour| neighbour.address().is_none())
        .map(|neighbour| neighbour.name.as_str())
        // Only where its names are answered: a network whose DNS is left
        // out names no lease, and takes no name from another.
        .filter(|name| served.contains(&Served::Dns) && !aliased.insert(*name))
        .collect();
    if !before.is_empty() {
        step = step.with("aliased_before", before.join(" "));
    }
    // And with a pool, the file of what its leases may be named and are
    // answered by besides, which the service that names them reads -- and
    // the names the network publishes already, under its subdomain: of the
    // machines the configuration gives, on any network this machine serves.
    // No lease's.
    if let (Some(_), Some(leased)) = (&network.dhcp, &own) {
        let taken: Vec<String> = given(config)
            .into_iter()
            .map(|name| format!("{name}.{leased}"))
            .collect();
        step = step.with("taken", taken.join(" "));
        step = step.writes(Place::path(atomos_config::expectations::lease_names_file(
            &network.name.value,
        )));
    }
    step
}

/// Every machine's name the configuration gives on the networks this one
/// serves: its own, and each of the project's other machines with an address
/// of its own there -- in order, each once. A client asking for one is asking
/// for a name the network's search domain finds first.
fn given(config: &Config) -> std::collections::BTreeSet<&str> {
    // A member of a pair, by its own name and its pair's.
    let mut names = std::collections::BTreeSet::from([config.host_name(), config.served_host()]);
    for network in config
        .networks
        .iter()
        .filter(|network| network.role.value == Role::Provider)
    {
        for neighbour in &network.neighbours {
            if neighbour.address().is_some() {
                names.insert(neighbour.name.as_str());
            }
        }
    }
    names
}

/// The file of `sysctl.d` the kernel is told in to leave a way out whose
/// cable is out aside (Q-272): beside the hardening's own settings,
/// applied to each interface as it appears.
const SYSCTL: &str = "70-atomos-ways-out";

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
    .writes(Place::path(KernelDirectory::Sysctl.file(SYSCTL)))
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

/// The input of the step that has the agent observe the networks kept
/// apart: its settings, as their file holds them.
const OBSERVED: &str = "observed";

/// The input of the step that has the agent observe the leased ways out
/// for an overlap with what a tunnel carries: its settings, as their file
/// holds them.
const OVERLAPPED: &str = "overlapped";

/// How long the observer may go without a sign of life before systemd
/// takes it for hung: it says one at every round and every half of this
/// while it waits for the kernel's next announcement.
const OBSERVER_WATCHDOG: &str = "3min";

/// The most memory the observer holds: the program's own pages and one
/// dump of the neighbour table, whose datagrams are 32 KiB each and whose
/// entries the kernel holds to `gc_thresh3` (1,024 for each family).
const OBSERVER_MEMORY: &str = "32M";

/// How the observer is started again after it failed or hung: soon, and
/// never given up.
const OBSERVER_RECOVERY: atomos_program_manifest::Recovery = atomos_program_manifest::Recovery {
    first: "1s",
    steps: 6,
    last: "1min",
};

/// The unit of `atomos-node observe-isolation` (research network-isolation
/// §6.1, roadmap M5.74), written from its manifest (`observer_manifest`).
#[must_use]
pub fn observer() -> systemd::Service {
    systemd::Service::declared(observer_manifest()).at_boot(
        systemd::Stage::MultiUser,
        "the networks kept apart are watched from the machine's start, with its networks",
    )
}

/// atomos-node's observer of the networks kept apart, as the build knows
/// it (decision 0323): a user of the moment, the machine's own network
/// namespace, netlink -- the kernel's neighbour table read and its
/// announcements heard, which any process may -- and local sockets, over
/// which it tells systemd it is ready and alive and the journal what it
/// found; no socket a packet leaves by, and no capability.
fn observer_manifest() -> atomos_program_manifest::ProgramManifest {
    use atomos_config::schema::networks::OBSERVER_UNIT;
    use atomos_program_manifest::{Kind, Limits, ProgramManifest, Restart, User};
    ProgramManifest {
        own: Some(&atomos_programs::NODE),
        start: vec!["observe-isolation".to_owned()],
        kind: Kind::Notify,
        watchdog: Some(OBSERVER_WATCHDOG.to_owned()),
        restart: Restart::Recovering(OBSERVER_RECOVERY),
        user: User::Dynamic,
        network: atomos_program_manifest::Network::KernelAndUnix,
        limits: Limits {
            memory: Some(OBSERVER_MEMORY.to_owned()),
            ..Limits::default()
        },
        ..ProgramManifest::new(
            OBSERVER_UNIT.trim_end_matches(".service"),
            "Observe the networks kept apart for a device that reaches this machine directly",
        )
    }
}

/// The observer's settings for `config`: each network this machine is a
/// client of whose provider keeps their clients apart, the provider's
/// address there and, where the project names its socket by one, the
/// hardware address it answers with -- none where there is no such network.
///
/// # Errors
///
/// [`Error::Unsupported`] where a provider's address is no IP address, or
/// its hardware address none: a mistake of the project's assembly, which
/// tells a client its provider's served address and its socket; and where
/// a network's name is no interface's ([`systemfile::interface`]).
pub fn observed(
    config: &Config,
) -> Result<Option<atomos_node::isolation::settings::Settings>, Error> {
    use atomos_node::isolation::evidence::HardwareAddress;
    use atomos_node::isolation::settings::{Kept, Settings};
    let networks = config
        .observed_apart()
        .into_iter()
        .map(|(network, provider)| {
            let name = systemfile::interface(ID, &network.name.value, "a network kept apart")?;
            let address = provider.parse().map_err(|_| Error::Unsupported {
                module: ID,
                problem: format!(
                    "{provider:?}, the provider's address on {}, is no IP address",
                    network.name.value
                ),
            })?;
            // What the provider answers with, where the project names its
            // socket by it: the observer judges by it alone.
            let answers = network
                .named_by
                .as_ref()
                .and_then(|by| by.hardware.as_deref())
                .map(|hardware| {
                    HardwareAddress::read(hardware).ok_or_else(|| Error::Unsupported {
                        module: ID,
                        problem: format!(
                            "{hardware:?}, the provider's hardware address on {}, is no \
                             hardware address",
                            network.name.value
                        ),
                    })
                })
                .transpose()?;
            Ok(Kept {
                network: name,
                providers: vec![address],
                answers: answers.into_iter().collect(),
            })
        })
        .collect::<Result<Vec<Kept>, Error>>()?;
    Ok((!networks.is_empty()).then_some(Settings { networks }))
}

/// The step that has the agent observe the networks kept apart that this
/// machine is a client of: its settings and its unit, declared at the
/// first such network.
fn observing(config: &Config) -> Result<Option<Step>, Error> {
    use atomos_config::schema::networks::OBSERVER_UNIT;
    use atomos_node::isolation::settings::FILE;
    let Some(settings) = observed(config)? else {
        return Ok(None);
    };
    let names: Vec<&str> = settings
        .networks
        .iter()
        .map(|kept| kept.network.as_str())
        .collect();
    let first = config
        .observed_apart()
        .first()
        .map(|(network, _)| at(&network.name));
    let mut step = Step::new(
        ID,
        format!(
            "Observe {} for a device that reaches this machine directly",
            names.join(", ")
        ),
        crate::limits::WRITES,
    )
    .reads(Place::path(format!(
        "{}/{OBSERVER_UNIT}",
        systemd::PACKAGED
    )))
    .writes(Place::path(FILE))
    .declared("networks.network", first)
    .with(OBSERVED, settings.written());
    for place in systemd::written_by(&observer()) {
        step = step.writes(place);
    }
    // The observer's line in the preset, added to the preset as the steps
    // before it left it (Q-106).
    Ok(Some(systemd::presets::deciding(step)))
}

/// The unit of `atomos-node observe-overlap` (attack-r7-1), written from
/// its manifest (`overlap_manifest`).
#[must_use]
pub fn overlap_observer() -> systemd::Service {
    systemd::Service::declared(overlap_manifest()).at_boot(
        systemd::Stage::MultiUser,
        "the ways out a lease numbers are watched from the machine's start, with its networks",
    )
}

/// atomos-node's observer of overlaps, as the build knows it (decision
/// 0323): the observer of isolation's walls -- a user of the moment, the
/// machine's own network namespace, netlink, its addresses read and their
/// announcements heard, which any process may, and local sockets to
/// systemd and the journal; no socket a packet leaves by, and no
/// capability. Its memory: the program's own pages and one dump of the
/// machine's addresses, far fewer than the neighbours the other holds. It
/// reads its settings, which it cannot start without, and runs under its
/// own `AppArmor` profile, enforced: a new unit brings its own profile
/// (D-20261230-0038-3), compiled from this manifest, with nothing beside it
/// to trace.
fn overlap_manifest() -> atomos_program_manifest::ProgramManifest {
    use atomos_config::schema::networks::OVERLAP_UNIT;
    use atomos_node::overlap::settings::FILE;
    use atomos_program_manifest::{Enforcement, Kind, Limits, ProgramManifest, Restart, User};
    ProgramManifest {
        own: Some(&atomos_programs::NODE),
        start: vec!["observe-overlap".to_owned()],
        kind: Kind::Notify,
        watchdog: Some(OBSERVER_WATCHDOG.to_owned()),
        restart: Restart::Recovering(OBSERVER_RECOVERY),
        user: User::Dynamic,
        network: atomos_program_manifest::Network::KernelAndUnix,
        readable: vec![FILE.to_owned()],
        limits: Limits {
            memory: Some(OBSERVER_MEMORY.to_owned()),
            ..Limits::default()
        },
        apparmor: Enforcement::Enforced,
        ..ProgramManifest::new(
            OVERLAP_UNIT.trim_end_matches(".service"),
            "Observe the ways out a lease numbers for a network that overlaps what a tunnel carries",
        )
    }
}

/// The observer of overlaps' settings for `config`: each way out a lease
/// numbers, and every prefix each tunnel carries -- none where there is no
/// such way out or no tunnel that carries anything
/// ([`Config::observed_for_overlap`]).
///
/// # Errors
///
/// [`Error::Unsupported`] where a way out's or a tunnel's name is no
/// interface's ([`systemfile::interface`]).
pub fn overlapping(
    config: &Config,
) -> Result<Option<atomos_node::overlap::settings::Settings>, Error> {
    let Some((ways, carried)) = config.observed_for_overlap() else {
        return Ok(None);
    };
    let ways = ways
        .into_iter()
        .map(|network| systemfile::interface(ID, &network.name.value, "a way out a lease numbers"))
        .collect::<Result<Vec<_>, Error>>()?;
    // Each tunnel's prefix once, in the order the tunnels carry them.
    let mut kept = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for tunnel in carried {
        let name = systemfile::interface(ID, &tunnel.interface, "a tunnel's interface")?;
        kept.extend(
            tunnel
                .prefixes
                .into_iter()
                .map(|prefix| (name.clone(), prefix.network()))
                .filter(|pair| seen.insert(pair.clone())),
        );
    }
    Ok(Some(atomos_node::overlap::settings::Settings {
        ways,
        carried: kept,
    }))
}

/// The step that has the agent observe the ways out a lease numbers for a
/// network that overlaps what a tunnel carries: its settings and its unit,
/// declared at the first such way out.
///
/// # Errors
///
/// As [`overlapping`].
fn overlap_watching(config: &Config) -> Result<Option<Step>, Error> {
    use atomos_config::schema::networks::OVERLAP_UNIT;
    use atomos_node::overlap::settings::FILE;
    let Some(settings) = overlapping(config)? else {
        return Ok(None);
    };
    let names: Vec<&str> = settings.ways.iter().map(InterfaceName::as_str).collect();
    let first = config
        .observed_for_overlap()
        .and_then(|(ways, _)| ways.first().map(|network| at(&network.name)));
    let mut step = Step::new(
        ID,
        format!(
            "Observe {} for a network that overlaps what a tunnel carries",
            names.join(", ")
        ),
        crate::limits::WRITES,
    )
    .reads(Place::path(format!("{}/{OVERLAP_UNIT}", systemd::PACKAGED)))
    .writes(Place::path(FILE))
    .declared("networks.network", first)
    .with(OVERLAPPED, settings.written());
    for place in systemd::written_by(&overlap_observer()) {
        step = step.writes(place);
    }
    // The observer's line in the preset, added to the preset as the steps
    // before it left it (Q-106).
    Ok(Some(systemd::presets::deciding(step)))
}

/// Write the observer of overlaps' settings, held to the program's own
/// reader, and its unit.
fn observe_overlap(build: &mut Build<'_>, written: &str) -> Result<(), Error> {
    use atomos_node::overlap::settings::{FILE, Settings};
    // What the program would refuse at its start is refused here, before an
    // image carries it.
    Settings::read(written).map_err(|error| Error::Unsupported {
        module: ID,
        problem: format!(
            "the observer of overlaps' settings, as planned, are ones it refuses: {}",
            atomos_error::said(&error)
        ),
    })?;
    systemfile::install(
        build.image,
        &SystemFile {
            path: FILE.to_owned(),
            contents: written.to_owned(),
            because: "the ways out a lease numbers and what each tunnel carries, which \
                      atomos-node observes for an overlap (networks)"
                .to_owned(),
        },
    )?;
    systemd::install(build.image, ID, &overlap_observer())
}

/// Write the observer's settings, held to the program's own reader, and
/// its unit.
fn observe(build: &mut Build<'_>, written: &str) -> Result<(), Error> {
    use atomos_node::isolation::settings::{FILE, Settings};
    // What the program would refuse at its start is refused here, before an
    // image carries it.
    Settings::read(written).map_err(|error| Error::Unsupported {
        module: ID,
        problem: format!(
            "the observer's settings, as planned, are ones it refuses: {}",
            atomos_error::said(&error)
        ),
    })?;
    systemfile::install(
        build.image,
        &SystemFile {
            path: FILE.to_owned(),
            contents: written.to_owned(),
            because: "the networks kept apart atomos-node observes, and their provider's \
                      addresses (networks)"
                .to_owned(),
        },
    )?;
    systemd::install(build.image, ID, &observer())
}

/// Write the kernel parameters for the ways out the step names, apart by
/// spaces: of several ways out (Q-272), one whose cable is out is left off
/// the routes at once, though it keeps its address, and the next is taken;
/// with the cable back, it is taken again. Each key in the path's spelling,
/// as an interface's name may hold a dot (a VLAN's, `eth0.10`).
fn leave_aside_when_down(build: &mut Build<'_>, ways: &str) -> Result<(), Error> {
    let settings = ways
        .split_whitespace()
        .map(|way| {
            systemfile::parameter(
                ID,
                &format!("net/ipv4/conf/{way}/ignore_routes_with_linkdown"),
                "1",
            )
        })
        .collect::<Result<Vec<_>, _>>()?;
    systemfile::install_kernel(
        build.image,
        ID,
        (ResourceKind::Sysctl, SYSCTL),
        "a way out whose cable is out is left aside for the next (Q-272)",
        &settings,
    )
}

/// The module.
#[derive(Debug)]
pub struct Networks;

/// The project's other machines on a served network, as its step holds
/// them: a line each, its name, its address or `-` for one it takes by
/// DHCP, and its hardware address there or `-` where its file does not
/// name its socket by one.
fn told(network: &Network) -> String {
    network
        .neighbours
        .iter()
        .map(|neighbour| {
            format!(
                "{} {} {}",
                neighbour.name,
                neighbour.address().unwrap_or("-"),
                neighbour.hardware.as_deref().unwrap_or("-")
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// The project's other machines that take their address on a served
/// network by DHCP, by name and hardware address where known.
type Leasing<'a> = Vec<(&'a str, Option<&'a str>)>;

/// The project's other machines on a served network as its step holds them:
/// those with an address of their own, which the resolver answers, and
/// those that take one by DHCP.
///
/// # Errors
///
/// [`Error::Unsupported`] for a line that is not three words, which the
/// planner does not write: a machine's name bound to nothing it was meant
/// for is refused, not guessed at.
fn neighbours(told: &str) -> Result<(Vec<Neighbour>, Leasing<'_>), Error> {
    let mut addressed = Vec::new();
    let mut leasing = Vec::new();
    for line in told.lines() {
        let [name, address, hardware] = line.split(' ').collect::<Vec<_>>()[..] else {
            return Err(Error::Unsupported {
                module: ID,
                problem: format!(
                    "{line:?} is no neighbour as a step holds one -- a name, an address or `-`, \
                     and a hardware address or `-` -- which the planner does not produce"
                ),
            });
        };
        if address == "-" {
            leasing.push((name, Some(hardware).filter(|hardware| *hardware != "-")));
        } else {
            addressed.push(Neighbour {
                name: name.to_owned(),
                address: address.to_owned(),
            });
        }
    }
    Ok((addressed, leasing))
}

/// The project's machines that take their address on a network by DHCP:
/// each one's name under `domain` -- the network's own subdomain -- bound to
/// its hardware address, and its whole name under `instance` besides, where
/// no network served before this one answers it already (`before`).
fn members(leasing: &Leasing<'_>, before: &[&str], domain: &str, instance: &str) -> Vec<Member> {
    leasing
        .iter()
        .map(|(name, hardware)| {
            let leased = format!("{name}.{domain}");
            let whole = format!("{name}.{instance}");
            Member {
                aliases: if before.contains(name) {
                    Vec::new()
                } else {
                    vec![whole]
                },
                name: leased,
                hardware: hardware.map(str::to_owned),
            }
        })
        .collect()
}

/// Where the machine asks about names it does not serve, as the step that
/// says so carries it.
///
/// # Errors
///
/// [`Error::Unsupported`] for a resolver of the project's said without its
/// name, or DNS over TLS served without the intermediate its certificate is
/// issued from, which the planner does not produce.
fn upstream(step: &Step, resolvers: Resolvers) -> Result<Upstream, Error> {
    let unnamed = || Error::Unsupported {
        module: ID,
        problem: "a resolver of the project's without the name it proves over TLS, which the \
                  planner does not produce"
            .to_owned(),
    };
    let root = match step.inputs.get(ROOTS_OF_THE_PROJECT) {
        Some(said) => Root::Project(read_asked(said).ok_or_else(unnamed)?),
        None => Root::of(resolvers),
    };
    let project = step
        .inputs
        .get(PROJECT)
        .map_or_default(|lines| lines.lines().collect::<Vec<_>>())
        .into_iter()
        .map(|line| {
            let (name, said) = line.split_once(' ').ok_or_else(unnamed)?;
            Ok(unbound::Zone {
                name: name.to_owned(),
                resolvers: read_asked(said).ok_or_else(unnamed)?,
            })
        })
        .collect::<Result<_, Error>>()?;
    let served = match step.inputs.get(SERVED_OVER_TLS) {
        Some(names) => {
            let words = |input: &str| -> Vec<String> {
                step.inputs.get(input).map_or_else(Vec::new, |said| {
                    said.split(' ')
                        .filter(|word| !word.is_empty())
                        .map(str::to_owned)
                        .collect()
                })
            };
            let issuing = step
                .inputs
                .get(SERVED_ISSUING)
                .ok_or_else(|| Error::Unsupported {
                    module: ID,
                    problem: "DNS over TLS served without the issuing intermediate its \
                              certificate is issued from, which the planner does not produce"
                        .to_owned(),
                })?;
            Some(Listener::new(
                names.split(',').map(str::to_owned).collect(),
                words(SERVED_ON),
                words(SERVED_TO),
                issuing.clone(),
            ))
        }
        None => None,
    };
    Ok(Upstream {
        // A machine that asks upstream holds answers to the threat feeds'
        // zones, which the threats module writes (decision 0089); one
        // that asks the project's resolvers is held to them there.
        protected: matches!(root, Root::Upstream(_)),
        root,
        refuse_rebinding: step.inputs.get("rebinding").map(String::as_str) == Some("refused"),
        validate: step.inputs.get("dnssec").map(String::as_str) != Some("off"),
        project,
        served,
        project_root: step.inputs.get(PROJECT_ROOT).cloned(),
    })
}

impl Module for Networks {
    fn id(&self) -> ModuleId {
        ID
    }

    fn after(&self) -> &'static [ModuleId] {
        // The conventions it writes through have to be registered, or the
        // declaration that this module calls them is only a comment. Where its
        // steps run is worked out from what they read and write (Q-106).
        &[unbound::ID, kea::ID, apt::ID]
    }

    fn same_machine(&self) -> &'static [ModuleId] {
        // NetworkManager, the backend of every network this module plans:
        // its first step installs it, and it owns the interfaces. The
        // resolver and the DHCP server are used only where a network is
        // served, so they are no need of every machine with a network.
        &[networkmanager::ID]
    }

    /// NetworkManager's units, and the resolver's, which its steps run
    /// (Q-398).
    fn package_units(&self) -> &'static [&'static str] {
        &UNITS
    }

    /// `atomos-network-manager`, everyone's to run: its unit runs it as its
    /// own account, with the one capability that account holds;
    /// `atomos-resolver-tls`, the front of the resolver's DNS over TLS; and
    /// `atomos-unbound-reload`, the resolver's reload, run as the
    /// resolver's account.
    fn programs(&self) -> &'static [Runs] {
        &[
            Runs {
                program: &atomos_programs::NETWORK_MANAGER,
                mode: 0o755,
            },
            Runs {
                program: &atomos_programs::RESOLVER_TLS,
                mode: 0o755,
            },
            Runs {
                program: &atomos_programs::UNBOUND_RELOAD,
                mode: 0o755,
            },
        ]
    }

    /// The resolver's reload for a machine that runs its own resolver: the
    /// condition the resolver's step, and with it its unit, is written on.
    /// The front of DNS over TLS where the machine serves networks under
    /// certified names: the resolver's step then writes the service of DNS
    /// over TLS (Q-634), the condition its units are written on.
    /// The atomos Network Manager for a machine whose links it owns -- the
    /// test world's preview (decision 0338), the one choice
    /// [`Subsystem::of`] makes: the condition its unit is written on.
    fn runs(&self, config: &Config, program: &atomos_programs::Program) -> bool {
        if program.name == atomos_programs::UNBOUND_RELOAD.name {
            matches!(config.resolution(), Resolution::Local(_))
        } else if program.name == atomos_programs::RESOLVER_TLS.name {
            unbound::reserved(config).is_some()
        } else {
            !config.networks.is_empty() && Subsystem::of(config) == Subsystem::AtomosNetworkManager
        }
    }

    fn legacy(&self) -> Option<&dyn Legacy> {
        Some(self)
    }
}

impl Legacy for Networks {
    /// The atomos Network Manager's account, where it owns the machine's
    /// links ([`Module::runs`]'s condition): the account its unit runs as,
    /// which the accounts' composer makes (roadmap M3.207).
    fn declare(&self, config: &Config, out: &mut Accounts<'_, '_>) -> Result<(), Error> {
        if self.runs(config, &atomos_programs::NETWORK_MANAGER) {
            account::service(out, &atomos_config::accounts::NETWORK_MANAGER)?;
        }
        if front_served(config) {
            account::service(out, &atomos_config::accounts::RESOLVER_FRONT)?;
        }
        Ok(())
    }

    fn steps(&self, config: &Config, _generated: &Generated) -> Result<Vec<Step>, Error> {
        let mut steps: Vec<Step> = Vec::new();

        // The backend first, because everything else on a network needs
        // something to own the interfaces -- and one step for the machine
        // rather than one per network, since a second network does not install
        // it again.
        if !config.networks.is_empty() {
            steps.push(systemd::Failed::carried(backend(config), config));
        }

        // Where this machine asks is one fact about the machine, so it is one
        // step -- and it comes first, because a served network whose resolver
        // has nowhere to forward to is a network that answers only for the
        // names it already knows. A machine that asks what its networks name
        // runs no resolver at all.
        match config.resolution() {
            Resolution::Local(Forwarding::Upstream(block)) => steps.push(systemd::Failed::carried(
                of_the_project(forwarding(block), config),
                config,
            )),
            Resolution::Local(Forwarding::Alone) => steps.push(systemd::Failed::carried(
                of_the_project(alone(), config),
                config,
            )),
            Resolution::Local(Forwarding::Project) => steps.push(systemd::Failed::carried(
                of_the_project(of_the_projects_resolvers(config), config),
                config,
            )),
            Resolution::Assigned | Resolution::Absent => {}
        }

        // Every network it serves is under the instance's domain, which a
        // machine that serves one has (Q-278): one without serves none.
        if let Some(domain) = &config.domain {
            // Addresses, where a network has a pool: one server for all of
            // them, which each network's step adds its part to.
            let pooled = pooled(config);
            if !pooled.is_empty() {
                steps.push(handing_out(config, &domain.value, &pooled));
            }
            // The neighbours whose whole name a served network before the
            // next one answers already.
            let mut aliased = std::collections::BTreeSet::new();
            // Each network it provides whose names or addresses atomos
            // serves (roadmap M3.172): one whose `without` leaves its DNS
            // out and that has no pool takes nothing of either.
            steps.extend(
                config
                    .networks
                    .iter()
                    .filter(|network| network.serves(Served::Dns) || network.serves(Served::Dhcp))
                    .map(|network| serving(config, network, &domain.value, &mut aliased)),
            );
        }

        // Several ways out (Q-272): one whose cable is out left off the
        // routes at once, so that the next is taken.
        if config.multi_wan() {
            steps.push(ordered(config));
        }

        // Each network this machine is a client of whose provider keeps
        // their clients apart, observed for a device that reaches it
        // directly (roadmap M5.74).
        steps.extend(observing(config)?);

        // Each way out a lease numbers, where a tunnel carries anything,
        // observed for a network that overlaps what it carries
        // (attack-r7-1).
        steps.extend(overlap_watching(config)?);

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
        if let Some(backend) = step.inputs.get("backend") {
            return owned_by(backend, step, build);
        }

        // The step that orders several ways out, which names no network it
        // serves.
        if let Some(ways) = step.inputs.get(WAYS_OUT) {
            return leave_aside_when_down(build, ways);
        }

        // The step that has the agent observe the networks kept apart.
        if let Some(written) = step.inputs.get(OBSERVED) {
            return observe(build, written);
        }

        // The step that has the agent observe the leased ways out.
        if let Some(written) = step.inputs.get(OVERLAPPED) {
            return observe_overlap(build, written);
        }

        // The step that says where to ask, which names no network.
        if let Some(resolvers) = Resolvers::of_step(step)? {
            return unbound::resolve(
                build,
                &upstream(step, resolvers)?,
                systemd::Failed::declared(step)?,
            );
        }

        // The step that hands addresses out, on every network with a pool.
        if let Some(pooled) = step.inputs.get(POOLED) {
            let networks: Vec<String> = pooled.split(' ').map(str::to_owned).collect();
            let named: Vec<String> = step
                .inputs
                .get(NAMED)
                .map_or_default(|named| named.split_whitespace().map(str::to_owned).collect());
            let failovers = step
                .inputs
                .get(FAILOVER)
                .map_or_else(|| Ok(Vec::new()), |said| failovers(said))?;
            return kea::hand_out(build, &networks, &named, &failovers);
        }

        serve(step, build)
    }
}

/// The backend step: the subsystem `backend` names made the owner of the
/// interfaces, and the resolver's file, the other half of the same
/// decision (Q-053) -- a machine that runs the resolver asks it on the
/// loopback, where Unbound answers; one that only joins networks asks
/// whoever they name, which the subsystem writes into a file of its own
/// under /run that the machine's resolver file is a link to, made here, so
/// that the subsystem never writes into /etc, which its confinement does
/// not let it (Q-091). A file there is no package's, and is replaced on
/// purpose.
fn owned_by(backend: &str, step: &Step, build: &mut Build<'_>) -> Result<(), Error> {
    let asked = match backend {
        backend if backend == networkmanager::ID.word() => {
            let backend = backend_of(step)?;
            networkmanager::own_the_interfaces(build, &backend, systemd::Failed::declared(step)?)?;
            backend.resolution
        }
        ATOMOS_NETWORK_MANAGER => {
            let resolution = resolution_of(step)?;
            subsystem::own_the_interfaces(build, systemd::Failed::declared(step)?)?;
            resolution
        }
        _ => return Err(missing("backend it knows")),
    };
    match asked {
        networkmanager::Resolution::ThisMachine => systemfile::install(
            build.image,
            &SystemFile {
                path: RESOLVER.to_owned(),
                contents: ASKS_ITSELF.to_owned(),
                because: "this machine runs its own resolver, and asks it (Q-053)".to_owned(),
            },
        ),
        networkmanager::Resolution::WhoeverAnswers if backend == networkmanager::ID.word() => {
            systemfile::replace(
                build.image,
                &SystemLink {
                    path: RESOLVER.to_owned(),
                    target: "../run/NetworkManager/resolv.conf".to_owned(),
                    because: "this machine joins networks and asks whoever answers on them \
                              (Q-053)"
                        .to_owned(),
                },
            )
        }
        // Refused rather than linked to a file nobody writes: whoever
        // answers is learnt by a lease, which the atomos Network Manager's
        // engines take (roadmap M21.6), not yet built.
        networkmanager::Resolution::WhoeverAnswers => Err(Error::Unsupported {
            module: ID,
            problem: "a machine that asks whoever answers on its networks, under the atomos \
                      Network Manager, which learns no resolver before its engines take leases \
                      (roadmap M21.6)"
                .to_owned(),
        }),
    }
}

/// What a served network's step serves, as the planner writes it: each
/// service by its word.
fn served(step: &Step) -> Result<Vec<Served>, Error> {
    let words: Vec<&str> = step
        .inputs
        .get(SERVED)
        .ok_or_else(|| missing(SERVED))?
        .split_whitespace()
        .collect();
    Ok(Served::EVERY
        .into_iter()
        .filter(|service| words.contains(&service.word()))
        .collect())
}

/// A served network's step: its names, and its addresses where it has a pool.
fn serve(step: &Step, build: &mut Build<'_>) -> Result<(), Error> {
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
    // A served network's address is a fixed one, as the planner writes it.
    let fixed: atomos_config::schema::networks::Fixed =
        address.parse().map_err(|_| Error::Unsupported {
            module: ID,
            problem: format!(
                "{address:?} is no served network's address with its prefix length, which the \
                 planner does not produce"
            ),
        })?;
    let subnet = fixed.subnet();
    // The address without its prefix length: what a client is told is where
    // to send packets, not how large the network is.
    let address = fixed.host().to_string();
    let domain = step.inputs.get("domain").cloned();
    let shared = step
        .inputs
        .get("pair")
        .zip(step.inputs.get("virtual"))
        .map(|(pair, address)| (pair.clone(), address.clone()));
    let (addressed, leasing) = match step.inputs.get("neighbours") {
        Some(told) => neighbours(told)?,
        None => (Vec::new(), Vec::new()),
    };
    let served = served(step)?;

    if served.contains(&Served::Dns) {
        unbound::serve(
            build,
            &unbound::Served {
                network: network.clone(),
                address: address.clone(),
                subnet: subnet.clone(),
                host: host.clone(),
                full_name: full_name.clone(),
                domain: domain.clone(),
                instance: instance.clone(),
                neighbours: addressed,
                shared: shared.clone(),
            },
        )?;
    }
    let Some((first, last)) = step
        .inputs
        .get("pool")
        .and_then(|range| range.split_once('-'))
    else {
        return Ok(());
    };
    let before: Vec<&str> = step
        .inputs
        .get("aliased_before")
        .map_or_default(|before| before.split(' ').collect());
    // A lease's name is under the network's own subdomain, which a network
    // with a pool and atomos's resolver always has: never directly under
    // the instance's domain, where it could be a public name, and never a
    // name alone, which would be a name at the top of the tree. Where its
    // DNS is left out, no lease is named (roadmap M3.172).
    let leased = if served.contains(&Served::Dns) {
        Some(domain.ok_or_else(|| missing("domain"))?)
    } else {
        None
    };
    // What a client is told its router, resolver and clock are: the pair's
    // virtual address, where the network is a pair's.
    let told = shared.map_or(address, |(_, address)| address);
    let resolvers = if served.contains(&Served::Dns) {
        vec![told.clone()]
    } else {
        step.inputs
            .get(RESOLVERS)
            .map_or_default(|said| said.split_whitespace().map(str::to_owned).collect())
    };
    kea::pool(
        build,
        &Pooled {
            network: network.clone(),
            address: told,
            resolvers,
            clock: served.contains(&Served::Ntp),
            subnet,
            pool: (first.to_owned(), last.to_owned()),
            members: leased
                .as_ref()
                .map_or_default(|leased| members(&leasing, &before, leased, instance)),
            domain: leased,
            taken: step
                .inputs
                .get("taken")
                .map_or_default(|taken| taken.split(' ').map(str::to_owned).collect()),
        },
    )
}
