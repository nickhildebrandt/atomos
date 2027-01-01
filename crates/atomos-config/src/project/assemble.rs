// SPDX-License-Identifier: Apache-2.0

//! A machine's configuration assembled from its entry, its file and the
//! project's blocks it is on ([`assemble_every`]): what the rest of atomos
//! reads, one machine at a time, as it always read one.

use std::collections::BTreeSet;

use atomos_yaml::Spanned;

use super::check::{every_variable_used, the_internet_said_where_nobody_provides};
use super::{
    Attachment, DEVICE, Entry, FILE, ImageFile, Instances, Project, ProjectNetwork, authorities,
    backups, cluster, controls, guests, host_keys, image_with, introduce, links, network_plan,
    one_provider_each, pair, plane, read, refused,
};
use crate::error::{Error, Location};
use crate::schema::networks::{Addressing, Dhcp, Fixed, Internet, Network, Pppoe, Role};
use crate::schema::secret_floor::SecretField;
use crate::schema::{Config, at};
use crate::substitution::Scope;

/// A machine's file `source`, read and assembled as the one machine of a
/// project that declares nothing else: no site, no network, no domain --
/// what atomos writes for itself, the prober's file, and a machine a test
/// needs nothing of a project for. Called `name`, a single machine of an
/// image project whatever it provides ([`lone`]).
///
/// # Errors
///
/// As [`image`](super::image) and [`assemble_every`].
pub fn alone(path: &str, name: &str, source: &str) -> Result<Config, Error> {
    alone_with(path, name, source, &Scope::default())
}

/// Read a machine's file as [`alone`] does, each `${name}` in it the value
/// `scope` gives its own variable (decision 0282, T1-T5): a lone file has
/// no project whose variables it knows.
///
/// # Errors
///
/// As [`alone`], and as [`image_with`].
pub fn alone_with(
    path: &str,
    name: &str,
    source: &str,
    scope: &Scope<'_>,
) -> Result<Config, Error> {
    let project = lone(name)?;
    let entry = &project.machines[0];
    let mut assembled = assemble_every(
        &project,
        FILE,
        vec![(entry, path.to_owned(), image_with(path, source, scope)?)],
    )?;
    let (_, _, config) = assembled.remove(0);
    Ok(config)
}

/// The project [`alone`] reads the machine `name`'s file in, [`alone_s`]:
/// an image project, never a managed one, whatever its machine provides --
/// a managed project chooses its plane in writing, and here no file is
/// there to write it in (Q-511).
///
/// # Errors
///
/// As [`read`].
pub fn lone(name: &str) -> Result<Project, Error> {
    let mut project = read(FILE, &alone_s(name))?;
    project.lone = true;
    Ok(project)
}

/// The project file [`alone`] reads its machine in: the machine, called
/// `name`, a single one, at one site of the project's own, on UTC, of one
/// person -- whoever runs it -- keeping its security evidence as atomos
/// recommends: atomos's own choices for a machine of no project of a
/// person's.
#[must_use]
pub fn alone_s(name: &str) -> String {
    let evidence = crate::schema::retention::Class::SecurityEvidence.recommended();
    format!(
        "name: {name}\nsites:\n  - name: {name}\n    timezone: UTC\n    people: 1\nmachines:\n  \
         - name: {name}\n    instances: one\nretention:\n  security_evidence: {evidence}d\n"
    )
}

/// Every network a machine is on, as it is on it -- `named`, the addresses
/// derived from its name, put at their attachments -- and where each
/// address no machine wrote is said: the project's, its network's range's
/// or the machine's name's.
fn networks(
    declared: &[&ProjectNetwork],
    path: &str,
    attachments: Vec<Attachment>,
    many: bool,
    mut named: Vec<network_plan::FromAName>,
) -> Result<(Vec<Network>, Vec<FromTheProject>), Error> {
    let mut networks = Vec::with_capacity(attachments.len());
    let mut derived = Vec::new();
    for ((index, attachment), declared) in attachments.into_iter().enumerate().zip(declared) {
        let from_its_name = named
            .iter()
            .position(|named| named.attachment == index)
            .map(|at| named.swap_remove(at));
        let network = network(declared, path, attachment, many, from_its_name)?;
        // An address the project's file says: derived from the network's
        // range or the machine's name. One the network hands out, or a
        // session's, is said at the machine's own line.
        let of_the_project =
            network.from_the_name.is_some() || network.address_derived && network.written_address();
        if of_the_project {
            derived.push(FromTheProject {
                at: at(&network.address),
                field: "networks.address",
                written: if network.from_the_name.is_some() {
                    "machines.name"
                } else {
                    "networks.range"
                },
            });
        }
        networks.push(network);
    }
    Ok((networks, derived))
}

/// The tunnels a machine is the end of: each `WireGuard` network of the
/// project's it provides -- a tunnel's end is its network's provider.
fn tunnel_ends(
    project: &Project,
    networks: &[crate::schema::networks::Network],
) -> Vec<crate::schema::wireguard::WireGuard> {
    networks
        .iter()
        .filter(|network| network.role.value == Role::Provider)
        .filter_map(|network| {
            let declared = project
                .networks
                .iter()
                .find(|declared| declared.name.value == network.name.value)?;
            let tunnelled = &declared.wireguard.as_ref()?.value;
            Some(crate::schema::wireguard::WireGuard {
                network: declared.name.clone(),
                port: tunnelled.port.clone(),
                peers: tunnelled.peers.clone(),
            })
        })
        .collect()
}

/// One machine assembled, with the addresses derived from its name on the
/// project's networks it is on ([`network_plan::addresses_from_names`]).
fn assemble_one(
    project: &Project,
    project_path: &str,
    (entry, machine, chosen): (&Entry, ImageFile, crate::choices::Chosen),
    (path, declared): (&str, &[&ProjectNetwork]),
    (named, management): (Vec<network_plan::FromAName>, plane::Management),
) -> Result<Config, Error> {
    let many = entry.instances.value == Instances::Many;
    pair::held(project, path, entry, &machine)?;
    let shared = pair::virtual_addresses(path, entry, &machine.networks, declared)?;
    let (networks, derived) = networks(declared, path, machine.networks, many, named)?;
    let pair = pair::shared(entry, shared, &networks);
    let wireguard = tunnel_ends(project, &networks);
    let ssh_hosts = project.ssh_hosts(entry, &host_keys::subdomains(&networks));
    let links = links::of(project, entry, &networks);
    let authorities = authorities::read(
        project_path,
        &project.authorities,
        project.domain.as_ref(),
        authorities::now(),
    )?;
    let config = Config {
        name: entry.name.clone(),
        domain: project.domain.clone(),
        description: machine.description,
        hostname: None,
        timezone: chosen.timezone,
        keyboard: chosen.keyboard,
        locale: chosen.locale,
        country: chosen.country,
        sleep: chosen.sleep,
        packages: machine.packages,
        files: machine.files,
        users: machine.users,
        networks,
        bonds: machine.bonds,
        hardware: machine.hardware,
        dns: machine.dns,
        firewall: machine.firewall,
        tests: with_the_project_s(machine.tests, project, entry),
        kiosk: machine.kiosk,
        desktop: machine.desktop,
        ssh: machine.ssh,
        diagnostics: machine.diagnostics,
        wireguard,
        dyndns: machine.dyndns,
        // Derived once every machine is assembled (`backups::derived`).
        backup: None,
        services: machine.services,
        vault: machine.vault,
        pools: machine.pools,
        retention: chosen.retention,
        file_cache: chosen.file_cache,
        time: project.time.clone(),
        target: chosen.target,
        acknowledge: machine.acknowledge,
        project_acknowledge: project.acknowledge.clone(),
        project: project.name.value.clone(),
        machine: None,
        // Derived of the machine as assembled, below.
        derived_settings: None,
        subsystem: crate::machine::Subsystem::NetworkManager,
        from_the_project: Vec::new(),
        trust: None,
        authorities,
        asks: asked_by(project, entry).cloned().collect(),
        links,
        published: published(project, project_path),
        recovery: recovery(project, project_path),
        updates: machine.updates,
        threats: project.threats.clone(),
        location: project.location.clone(),
        telemetry: project.telemetry.clone(),
        cryptographic_exceptions: project.cryptographic_exceptions.clone(),
        allowances: project.allowances.clone(),
        administrators: crate::schema::administrators::appointed(&project.administrators),
        brake: project.brake.clone(),
        passwords: project.passwords.clone(),
        roles: project.roles.clone(),
        emergency_contacts: project.emergency_contacts.clone(),
        administration: super::administration::of(project),
        scale: scale(project),
        // Derived once every machine is assembled (`single_points::derived`).
        single_points: Vec::new(),
        pair,
        ssh_hosts,
        management,
        // Its cluster and the members' names; their network and addresses
        // once every machine is assembled (`cluster::clustered`).
        cluster: cluster::provisional(project, entry),
        // Its seat of the sites' agreement group, once every machine is
        // assembled (`sitesgroup::seated`).
        sites_group: None,
    };
    if many {
        nothing_of_one_in_a_class(path, &config)?;
    }
    let mut config = config;
    config.derived_settings = guests::derived(project, entry, &config);
    let mut owned = from_the_project(&config);
    owned.extend(derived);
    owned.extend(written_there(project, entry, &config));
    config
        .validate(path)
        .and_then(|()| tests_named_once(path, &config))
        .map_err(|error| attributed(error, (project_path, path), &owned))?;
    // After the fields' own checks, which say more of an empty list they
    // require: what is left is a field nobody needed to write.
    if let Some(empty) = machine.written_empty {
        return Err(*empty);
    }
    if many {
        owned.push(named_as_a_class(&mut config, entry));
    }
    config.from_the_project = owned;
    Ok(config)
}

/// What a machine of `project`, read from `project_path`, is told of its
/// updates (decision 0098): the project and its owners, the administrators
/// who hold `full` and alone sign a version and push it (decision 0096) --
/// nothing where it has none, as nobody could sign one.
fn published(project: &Project, project_path: &str) -> Option<crate::schema::update::Published> {
    let administrators =
        crate::schema::administrators::owners(project_path, &project.administrators);
    let first = project
        .administrators
        .iter()
        .find(|entry| crate::schema::administrators::is_owner(entry))?;
    (!administrators.is_empty()).then(|| crate::schema::update::Published {
        project: project.name.value.clone(),
        at: at(&first.name),
        administrators,
        // Checked as the project was read (`Project::check`): what does not
        // read was refused there.
        brake: crate::schema::brake::limits(project_path, project.brake.as_ref())
            .unwrap_or_default(),
        // A member of the cluster that runs the workloads is told them as
        // the cluster is (`cluster::clustered`).
        entries: atomos_brake::kept::Kept::default(),
    })
}

/// The public half of `project`'s recovery key, read from `project_path`,
/// where it has one: every machine of it carries it (decision 0258 as
/// amended 2026-12-24, roadmap M8.48).
fn recovery(project: &Project, project_path: &str) -> Option<crate::schema::update::RecoveryKey> {
    let recovery = project.recovery.as_ref()?;
    // Checked as the project was read (`Project::check`): what does not
    // read was refused there.
    let read = crate::schema::recovery::read(project_path, recovery).ok()?;
    Some(crate::schema::update::RecoveryKey {
        key: read.key,
        at: at(&recovery.key),
    })
}

/// The scale of `project` (Q-617): its sites' people together -- a site's
/// headcount is required, and one not written is refused before any machine
/// is assembled ([`crate::choices`]) -- and its machines, each one, a pair's
/// two members two and a class's devices none of their own: they are its
/// people's, counted as people.
pub(crate) fn scale(project: &Project) -> crate::risk::Scale {
    crate::risk::Scale {
        people: project
            .sites
            .iter()
            .filter_map(|site| site.people.as_ref())
            .map(|people| u64::from(people.value))
            .sum(),
        machines: project
            .machines
            .iter()
            .map(|entry| match entry.instances.value {
                Instances::One => 1,
                Instances::Pair => 2,
                Instances::Many => 0,
            })
            .sum(),
    }
}

/// What of a machine's the project file says beyond its fields: a link's
/// key and its port, said of the link's lines there, and a test of the
/// project's, said of its lines there, whatever of it is refused or
/// claimed.
fn written_there(project: &Project, entry: &Entry, config: &Config) -> Vec<FromTheProject> {
    config
        .links
        .iter()
        .flat_map(|link| [Some(link.entered), link.port_at])
        .flatten()
        .map(|at| FromTheProject {
            at,
            field: "links",
            written: "links",
        })
        .chain(
            of_the_project(project, entry)
                .chain(asked_by(project, entry))
                .flat_map(crate::schema::operator_tests::Test::spans)
                .map(|at| FromTheProject {
                    at,
                    field: "tests",
                    written: "tests",
                }),
        )
        .collect()
}

/// Each test of a machine named once, whoever wrote it -- the machine's file
/// or the project's, of it or asked by it: its name is the machine's claim's.
fn tests_named_once(path: &str, config: &Config) -> Result<(), Error> {
    let names: Vec<Spanned<String>> = config
        .tests
        .iter()
        .chain(&config.asks)
        .map(|test| test.name.clone())
        .collect();
    crate::schema::once(path, &names, "tests.name", "test name")
}

/// A class's host name, which is each device's own (Q-273): its name, and
/// digits its machine ID gives it at boot -- written down from its entry,
/// once what a file may say is checked: nobody writes one. Answers where it
/// is the project's.
fn named_as_a_class(config: &mut Config, entry: &Entry) -> FromTheProject {
    config.hostname = Some(Spanned::new(
        format!("{}{DEVICE}", entry.name.value),
        entry.instances.defined,
    ));
    FromTheProject {
        at: at(&entry.instances),
        field: "hostname",
        written: "machines.instances",
    }
}

/// A machine's tests, `own`, and the project's of it, each as its own -- its
/// `on` said, and that it is written in the project file, whose directory
/// its files' sources are relative to.
fn with_the_project_s(
    own: Vec<crate::schema::operator_tests::Test>,
    project: &Project,
    entry: &Entry,
) -> Vec<crate::schema::operator_tests::Test> {
    own.into_iter()
        .chain(
            of_the_project(project, entry).map(|test| crate::schema::operator_tests::Test {
                on: None,
                in_the_project: true,
                ..test.clone()
            }),
        )
        .collect()
}

/// The project's tests of the machine `entry` is, asked on it or by the
/// prober: not those another machine asks of it, which are that machine's.
fn of_the_project<'a>(
    project: &'a Project,
    entry: &'a Entry,
) -> impl Iterator<Item = &'a crate::schema::operator_tests::Test> + 'a {
    project.tests.iter().filter(|test| {
        test.on
            .as_ref()
            .is_some_and(|on| on.value == entry.name.value)
            && project.asked_from_a_machine(test).is_none()
    })
}

/// The project's tests the machine `entry` is asks of the others.
fn asked_by<'a>(
    project: &'a Project,
    entry: &'a Entry,
) -> impl Iterator<Item = &'a crate::schema::operator_tests::Test> + 'a {
    project.tests.iter().filter(|test| {
        project
            .asked_from_a_machine(test)
            .is_some_and(|from| from.name.value == entry.name.value)
    })
}

/// A value a machine of a project takes from the project: where it was
/// written there, the field it is in the machine, and the field it is
/// written as in the project file -- the clock is the machine's
/// `timezone` and the project's `sites.timezone`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FromTheProject {
    /// Its place in the project file.
    pub at: Location,
    /// The field it is in the assembled machine.
    pub field: &'static str,
    /// The field it is written as in the project file.
    pub written: &'static str,
}

/// What only a single machine may say, refused in a class's file (round 15,
/// a single machine or a class, rules 1 and 4): every device of a class is
/// the same image, so what it holds, every device holds.
///
/// - A database served its clients by a certificate of the internal CA:
///   issuing one needs the CA's key in the machine's vault, and the CA's key
///   is on the one machine that issues, not on any number of them. A class
///   serves no network, so no clock over NTS either.
/// - The instance's domain kept pointing at the machine: one name, kept by
///   whichever device asked last.
/// - A port that is a card's hardware address: one device's card, which no
///   other device has -- a class's ports are slots, or found by the
///   installer (round 15, rule 4).
fn nothing_of_one_in_a_class(path: &str, config: &Config) -> Result<(), Error> {
    let card = config
        .networks
        .iter()
        .filter_map(|network| Some((network.socket.as_ref()?, "networks.socket")))
        .chain(
            config
                .bonds
                .iter()
                .flat_map(|bond| bond.sockets.iter().map(|port| (port, "bonds.sockets"))),
        )
        .find(|(port, _)| atomos_network_plan::is_hardware_address(&port.value));
    if let Some((port, field)) = card {
        return Err(refused(
            path,
            at(port),
            field,
            (
                "a class's socket is the PCI slot its card is in, never a card's hardware \
                 address",
                "the slot, as udev names it (`pci-0000:00:10.0`) -- `udevadm info \
                 --query=property --property=ID_PATH /sys/class/net/<interface>` says it on a \
                 device of the class -- or a bond's name",
            ),
            format!("{:?}", port.value),
            "a hardware address is one device's card, and every other device of the class has \
             another: name the slot the card is in, which every device of the class has alike",
        ));
    }
    if let Some(dyndns) = &config.dyndns {
        return Err(refused(
            path,
            at(&dyndns.protocol),
            "dyndns",
            (
                "the instance's domain kept by a class",
                "a single machine that keeps it",
            ),
            "a dyndns block".to_owned(),
            "one name points at one machine: kept by every device of a class, it points at \
             whichever asked last",
        ));
    }
    Ok(())
}

/// Where each reference to a secret the project's file writes for the
/// machine is written there, by the field it is: its threat feeds' and
/// location service's keys, its administrators' keys, and what the project's
/// own blocks and the machine's entry say of the machine -- the receiver it
/// ships its journal to, its links, its pair, its site's cluster -- each of
/// whose keys the vault keeps.
fn secrets_of_the_project(config: &Config, take: &mut impl FnMut(Location, SecretField)) {
    if let Some(threats) = &config.threats {
        for key in threats
            .value
            .iter()
            .filter_map(|threat| threat.key.as_ref())
        {
            take(at(key), SecretField::ThreatsKey);
        }
    }
    if let Some(key) = config
        .location
        .as_ref()
        .and_then(|location| location.value.key.as_ref())
    {
        take(at(key), SecretField::LocationKey);
    }
    if let Some(published) = &config.published {
        take(published.at, SecretField::Administrators);
    }
    if let Some(administration) = &config.administration {
        take(administration.at, SecretField::Administrators);
    }
    if let Some(telemetry) = &config.telemetry {
        take(at(telemetry), SecretField::Telemetry);
    }
    for link in &config.links {
        take(link.entered, SecretField::LinksName);
    }
    if let Some(pair) = &config.pair {
        take(pair.entered, SecretField::MachinesInstances);
    }
    if let Some(cluster) = &config.cluster {
        take(cluster.entered, SecretField::SitesCluster);
    }
}

/// Where the assembled configuration's values from the project file were
/// written there, and the field each is: what a refusal of them is said of.
fn from_the_project(config: &Config) -> Vec<FromTheProject> {
    let mut owned = Vec::new();
    let mut take = |at: Location, field: &'static str, written: &'static str| {
        owned.push(FromTheProject { at, field, written });
    };
    take(at(&config.name), "name", "machines.name");
    take(
        config.retention.security_evidence.at,
        "retention.security_evidence",
        "retention.security_evidence",
    );
    if let Some(threats) = &config.threats {
        take(at(threats), "threats", "threats");
        for threat in &threats.value {
            take(
                threat.at().unwrap_or_else(|| at(threats)),
                "threats",
                "threats",
            );
        }
    }
    if let Some(location) = &config.location {
        take(at(location), "location", "location");
        if let Some(lookup) = &location.value.lookup {
            take(at(lookup), "location.lookup", "location.lookup");
        }
    }
    written_of_the_telemetry(config, &mut take);
    if let Some(time) = &config.time {
        take(at(time), "time", "time");
        for server in &time.value.servers {
            take(at(server), "time.servers", "time.servers");
        }
    }
    for exception in &config.cryptographic_exceptions {
        if let Some(server) = &exception.server {
            take(
                at(server),
                "cryptographic_exceptions.server",
                "cryptographic_exceptions.server",
            );
        }
        if let Some(served) = &exception.served {
            take(
                at(served),
                "cryptographic_exceptions.served",
                "cryptographic_exceptions.served",
            );
        }
        take(
            at(&exception.allows),
            "cryptographic_exceptions.allows",
            "cryptographic_exceptions.allows",
        );
    }
    if let Some(recovery) = &config.recovery {
        take(recovery.at, "recovery.key", "recovery.key");
    }
    if let Some(administration) = &config.administration {
        for waiting in &administration.waiting {
            take(waiting.at, "administrators.name", "administrators.name");
        }
    }
    if let Some(telemetry) = &config.telemetry {
        take(at(&telemetry.value.to), "telemetry.to", "telemetry.to");
        if let Some(authority) = &telemetry.value.authority {
            take(at(authority), "telemetry.authority", "telemetry.authority");
        }
    }
    secrets_of_the_project(config, &mut |at, field| {
        take(at, field.path(), field.path());
    });
    written_of_the_policies(config, &mut take);
    if let plane::Management::Plane {
        perimeter: Some(perimeter),
        ..
    } = &config.management
    {
        take(perimeter.at, "plane", "plane");
    }
    take(at(&config.timezone), "timezone", "sites.timezone");
    if let Some(country) = &config.country {
        take(at(country), "country", "sites.country");
    }
    for external in config
        .administrators
        .iter()
        .filter_map(|appointed| appointed.external)
    {
        take(
            external,
            "administrators.external",
            "administrators.external",
        );
    }
    for network in &config.networks {
        written_of_the_network(network, &mut take);
    }
    written_of_the_tunnels(config, &mut take);
    owned
}

/// Where the security receiver was written in the project file, whose
/// finding (`receiver-outside-retention`) the project's file acknowledges,
/// as it names the receiver (roadmap M7.55): [`from_the_project`]'s.
fn written_of_the_telemetry(
    config: &Config,
    take: &mut impl FnMut(Location, &'static str, &'static str),
) {
    if let Some(security) = config
        .telemetry
        .as_ref()
        .and_then(|telemetry| telemetry.value.security())
    {
        take(
            at(security.to),
            "telemetry.security.to",
            "telemetry.security.to",
        );
        // And its authority, whose claim (`telemetry:security-authority`)
        // says it where the project's file writes it.
        if let Some(authority) = security.authority {
            take(
                at(authority),
                "telemetry.security.authority",
                "telemetry.security.authority",
            );
        }
    }
}

/// Where the tunnels' values from the project file were written there:
/// [`from_the_project`]'s, a tunnel being its network's, every line of it.
fn written_of_the_tunnels(
    config: &Config,
    take: &mut impl FnMut(Location, &'static str, &'static str),
) {
    for access in &config.wireguard {
        // The network it is on is the network's own line.
        take(
            at(&access.network),
            SecretField::WireguardNetwork.path(),
            "networks.name",
        );
        let mut lines = vec![at(&access.network), at(&access.peers)];
        lines.extend(access.port.as_ref().map(at));
        for peer in &access.peers.value {
            lines.extend([at(&peer.name), at(&peer.address), at(&peer.key)]);
            lines.extend(peer.tunnel.as_ref().map(at));
        }
        for line in lines {
            take(line, "wireguard", "networks.wireguard");
        }
    }
}

/// Where the project's policies and metadata the configuration takes were
/// written there: the brake's lists and rates, the password policy, the domain and
/// each emergency contact's duty.
fn written_of_the_policies(
    config: &Config,
    take: &mut impl FnMut(Location, &'static str, &'static str),
) {
    if let Some(brake) = &config.brake {
        // Each list, which its class's claim is placed at, and each rate in
        // it, which a refusal is.
        for (_, block, _) in brake.scopes() {
            for rates in block.into_iter().filter_map(|(_, rates)| rates) {
                take(at(rates), "brake", "brake");
            }
        }
        for (_, _, _, rate) in brake.rates() {
            take(at(rate), "brake", "brake");
        }
    }
    if let Some(passwords) = &config.passwords {
        take(
            at(&passwords.minimum_length),
            "passwords.minimum_length",
            "passwords.minimum_length",
        );
    }
    for role in &config.roles {
        take(at(&role.name), "roles.name", "roles.name");
    }
    if let Some(domain) = &config.domain {
        take(at(domain), "domain", "domain");
    }
    for contact in &config.emergency_contacts {
        take(
            at(&contact.duty),
            "emergency_contacts.duty",
            "emergency_contacts.duty",
        );
    }
}

/// Where a network's values from the project file were written there, each
/// as the assembled machine has it: [`from_the_project`]'s, network by
/// network.
fn written_of_the_network(
    network: &Network,
    take: &mut impl FnMut(Location, &'static str, &'static str),
) {
    // Each written as the assembled machine has it.
    let connections = network.connections.as_ref();
    let said = [
        (network.vlan.as_ref().map(at), "networks.vlan"),
        // The internet a machine's `way_out` states stands at that line, in
        // the machine's file; the project's, where it says the internet is
        // there, is the project's (D8).
        (
            network
                .internet
                .as_ref()
                .filter(|_| !network.internet_by_way_out)
                .map(at),
            "networks.internet",
        ),
        (network.range.as_ref().map(at), "networks.range"),
        (network.subdomain.as_ref().map(at), "networks.subdomain"),
        (network.isolation.as_ref().map(at), "networks.isolation"),
        (network.rate.as_ref().map(at), "networks.rate"),
        (network.upload.as_ref().map(at), "networks.upload"),
        (network.download.as_ref().map(at), "networks.download"),
        (connections.map(at), "networks.connections"),
        (
            connections
                .and_then(|connections| connections.value.concurrent.as_ref())
                .map(at),
            "networks.connections.concurrent",
        ),
        (
            connections
                .and_then(|connections| connections.value.new.as_ref())
                .map(at),
            "networks.connections.new",
        ),
    ];
    for (location, field) in said {
        if let Some(location) = location {
            take(location, field, field);
        }
    }
    if let Some(dhcp) = &network.dhcp {
        take(at(&dhcp.range), "networks.dhcp.range", "networks.dhcp");
    }
    for without in &network.without {
        take(at(without), "networks.without", "networks.without");
    }
    if let Some(wifi) = &network.wifi {
        take(at(&wifi.ssid), "networks.wifi.ssid", "networks.wifi.ssid");
        let passphrase = SecretField::WifiPassphrase.path();
        take(at(&wifi.passphrase), passphrase, passphrase);
    }
}

/// A refusal of the assembled configuration, said of the file each of its
/// lines is in: a value the project gave is the project file's line, and
/// its field the one written there -- `sites.timezone`, not the machine's
/// `timezone`.
fn attributed(error: Error, (project, machine): (&str, &str), owned: &[FromTheProject]) -> Error {
    let ours = |location: Location, field: &str| {
        owned
            .iter()
            .find(|owned| owned.at == location && field.starts_with(owned.field))
    };
    let renamed = |field: &mut String, owned: &FromTheProject| {
        *field = format!("{}{}", owned.written, &field[owned.field.len()..]);
    };
    match error {
        Error::Invalid(mut invalid) => match ours(invalid.location, &invalid.field) {
            Some(owned) => {
                project.clone_into(&mut invalid.path);
                renamed(&mut invalid.field, owned);
                Error::Invalid(invalid)
            }
            None => Error::Invalid(invalid),
        },
        Error::Contradiction(mut contradiction) => {
            let primary = ours(contradiction.primary.location, &contradiction.primary.field);
            if let Some(owned) = primary {
                renamed(&mut contradiction.primary.field, owned);
            }
            let (own, other) = if primary.is_some() {
                (project, machine)
            } else {
                (machine, project)
            };
            own.clone_into(&mut contradiction.path);
            for anchor in &mut contradiction.related {
                let theirs = ours(anchor.location, &anchor.field);
                if let Some(owned) = theirs {
                    renamed(&mut anchor.field, owned);
                }
                if theirs.is_some() != primary.is_some() {
                    anchor.file = Some(other.to_owned());
                }
            }
            Error::Contradiction(contradiction)
        }
        // Nothing of another machine's file to attribute: an assembled
        // configuration's checks say one refusal, and several are said only
        // of the files' reading, before any machine is assembled.
        other @ (Error::Parse { .. }
        | Error::Unwritten(_)
        | Error::Unacknowledged(_)
        | Error::Unbuilt(_)
        | Error::Refusals(_)) => other,
    }
}

/// The project's network each attachment of each machine names, in the
/// order they are written: what every inference of the project from its
/// machines' networks reads.
///
/// # Errors
///
/// Every attachment that names a network the project does not declare,
/// each at the line of the machine's file that names it, with the
/// project's network nearest the name as the mend.
fn declared_networks<'p>(
    project: &'p Project,
    machines: &[(&Entry, String, ImageFile)],
) -> Result<Vec<Vec<&'p ProjectNetwork>>, Error> {
    let mut declared = Vec::with_capacity(machines.len());
    let mut refusals = Vec::new();
    // A line refused once: the members of a pair are read from one file.
    let mut said = BTreeSet::new();
    for (_, path, machine) in machines {
        let mut found = Vec::with_capacity(machine.networks.len());
        for attachment in &machine.networks {
            match project.network(&attachment.network.value) {
                Some(network) => found.push(network),
                None if said.insert((path, attachment.network.defined)) => {
                    refusals.push(undeclared(project, path, attachment));
                }
                None => {}
            }
        }
        declared.push(found);
    }
    Error::every(refusals).map_or(Ok(declared), Err)
}

/// The refusal of `attachment`, which names a network the project does not
/// declare: at its line, the project's networks offered, the nearest as the
/// mend.
fn undeclared(project: &Project, path: &str, attachment: &Attachment) -> Error {
    let known: Vec<&str> = project
        .networks
        .iter()
        .map(|network| network.name.value.as_str())
        .collect();
    let near = atomos_yaml::near::nearest(&attachment.network.value, known.iter().copied());
    let remedy = if near.is_empty() {
        "declare the network once, in the project, and say here that the machine is on it"
            .to_owned()
    } else {
        format!(
            "did you mean {}? A network is declared once, in the project, and a machine says \
             here that it is on it",
            atomos_yaml::near::either(&near)
        )
    };
    crate::error::Invalid {
        path: path.to_owned(),
        location: at(&attachment.network),
        field: "networks.network".to_owned(),
        problem: "a network the project does not declare".to_owned(),
        expected: format!("one of the project's networks: {}", known.join(", ")),
        found: format!("{:?}", attachment.network.value),
        remedy,
    }
    .at()
}

/// One network as the machine is on it: the project's network, and the
/// machine's attachment to it -- at the address its name leads to, where
/// the project derives one.
fn network(
    declared: &ProjectNetwork,
    path: &str,
    attachment: Attachment,
    many: bool,
    from_its_name: Option<network_plan::FromAName>,
) -> Result<Network, Error> {
    if many && attachment.provides() {
        return Err(refused(
            path,
            at(&attachment.role()),
            "networks.role",
            (
                "a class that provides a network",
                "consumer: only a single machine provides anything",
            ),
            format!(
                "{:?} provided by every device of a class",
                attachment.network.value
            ),
            "make the provider a machine of its own, `instances: one`: of a network, there is \
             one provider, and a class is any number",
        ));
    }
    a_way_out_where_one_can_be(path, &attachment)?;
    let (address, from_the_name) = match from_its_name {
        Some(named) => (named.address, Some(named.told)),
        None => (address(declared, path, &attachment, many)?, None),
    };
    // What its provider does on it -- its names, its addresses handed out,
    // its clients kept apart -- is the provider's alone; every machine on it
    // is on its VLAN, and joins its radio.
    let runs = attachment.provides();
    let handed = address.value == Addressing::Dhcp;
    let role = attachment.role();
    let address_derived = attachment.address.is_none();
    // What the internet is to it, and whether the machine's way out says so.
    let internet = match (
        attachment.way_out.as_ref(),
        declared.internet.as_ref().map(|internet| internet.value),
    ) {
        // Its way out, as the machine says, where the project says the
        // internet is not on the network: behind it, and not reaching in --
        // a router of the project's translates the addresses -- said at its
        // own line. Where the project says the internet is there, the way
        // out written states what that says (D8).
        (Some(way_out), None | Some(Internet::None)) => (
            Some(Spanned::new(Internet::Outbound, way_out.defined)),
            true,
        ),
        _ => (declared.internet.clone(), false),
    };
    Ok(Network {
        address_derived,
        // Told once every machine is read ([`introduce`]).
        kept_apart_by_its_provider: false,
        name: attachment.network,
        role,
        address,
        vlan: declared.vlan.clone(),
        subdomain: declared.subdomain.clone().filter(|_| runs),
        dhcp: declared
            .dhcp
            .clone()
            .filter(|_| runs)
            .map(|range| Dhcp { range }),
        without: declared
            .without
            .as_ref()
            .filter(|_| runs)
            .map_or_default(|without| without.value.clone()),
        wifi: declared.wifi.clone(),
        pppoe: attachment.pppoe,
        gateway: attachment.gateway,
        priority: attachment.priority,
        socket: attachment.socket,
        tagged: attachment.tagged,
        isolation: declared.isolation.clone().filter(|_| runs),
        rate: declared.rate.clone().filter(|_| runs),
        upload: declared.upload.clone().filter(|_| runs),
        download: declared.download.clone().filter(|_| runs),
        connections: declared.connections.clone().filter(|_| runs),
        neighbours: Vec::new(),
        named_by: None,
        from_the_name,
        // Refused above where it is `false`: written, it is `true`.
        way_out: attachment.way_out.as_ref().map(at),
        internet_by_way_out: internet.1,
        internet: internet.0,
        // Its addresses, where somebody else's DHCP server hands this
        // machine one of them: what an inward service is accepted from.
        range: declared.range.clone().filter(|_| !runs && handed),
    })
}

/// A machine's `way_out` (Q-272), where it says one: `true`, on a network
/// of somebody else's -- never one it provides. Where the internet is behind
/// or reaches into the network already, it states that (D8). `false` says
/// nothing (§11b): a network is no way out unless the project derives it as
/// one or the file says it is, and the derivation is not withdrawn by it.
fn a_way_out_where_one_can_be(path: &str, attachment: &Attachment) -> Result<(), Error> {
    let Some(way_out) = attachment.way_out.as_ref() else {
        return Ok(());
    };
    if !way_out.value {
        return Err(refused(
            path,
            at(way_out),
            "networks.way_out",
            (
                "`way_out: false`, which says nothing",
                "`way_out: true`, or no `way_out`",
            ),
            format!("way_out: false on {:?}", attachment.network.value),
            "leave it out: a network is the machine's way out only where the project derives \
             it or `way_out: true` says it, and `false` withdraws no derivation",
        ));
    }
    if !attachment.provides() {
        return Ok(());
    }
    Err(refused(
        path,
        at(way_out),
        "networks.way_out",
        (
            "a way out on a network this machine provides",
            "way_out on a network of somebody else's",
        ),
        format!("way_out on {:?}", attachment.network.value),
        "this machine provides it: its way out is somebody else's network",
    ))
}

/// An address a machine's file writes on a network with a range: one of the
/// range's hosts -- not another network's, which the range's prefix length
/// would quietly make it one of, and not the range's own address or its
/// broadcast address, which no host holds. An address that is none is the
/// machine's checks' to say.
fn a_host_of(
    declared: &ProjectNetwork,
    path: &str,
    written: &Spanned<String>,
    range: crate::schema::networks::Fixed,
) -> Result<(), Error> {
    let Ok(address) = written.value.parse::<std::net::Ipv4Addr>() else {
        return Ok(());
    };
    let length = range.prefix();
    let network = u32::from(range.first());
    let host = u32::from(address);
    let broadcast = u32::from(range.last());
    // A /31 has two hosts and neither address is the network's; a /32 one.
    let edges = length < 31 && (host == network || host == broadcast);
    if range.holds(address) && !edges {
        return Ok(());
    }
    let range = declared
        .range
        .as_ref()
        .map_or("", |range| range.value.as_str());
    let (first, last) = if length < 31 {
        (network + 1, broadcast - 1)
    } else {
        (network, broadcast)
    };
    Err(refused(
        path,
        at(written),
        "networks.address",
        (
            if edges {
                "the range's own address or its broadcast address, which no host holds"
            } else {
                "an address outside the network's range"
            },
            &format!(
                "a host of {range}, written alone: {} to {}",
                std::net::Ipv4Addr::from(first),
                std::net::Ipv4Addr::from(last)
            ),
        ),
        format!("{:?} on {:?}", written.value, declared.name.value),
        "an address on a network the project gives a range is one of its hosts, its prefix \
         length the range's",
    ))
}

/// The machine's address on a network: as written -- with the network's
/// prefix length, where the project declares its range -- or, for the
/// provider of a network with a range, its first host, derived; a class's
/// by DHCP. A single machine's derived from its name is the whole project's
/// to say ([`network_plan::addresses_from_names`]), not this.
pub(super) fn address(
    declared: &ProjectNetwork,
    path: &str,
    attachment: &Attachment,
    many: bool,
) -> Result<Spanned<Addressing>, Error> {
    if let Some(session) = &attachment.pppoe {
        return dialled(path, attachment, session, many);
    }
    let range = declared
        .range
        .as_ref()
        .and_then(|range| range.value.parse::<Fixed>().ok());
    let Some(written) = &attachment.address else {
        return Ok(match range {
            Some(range) if attachment.provides() => {
                let first = u32::from(range.host()).wrapping_add(1);
                let defined = declared.range.as_ref().unwrap_or(&declared.name).defined;
                Spanned::new(
                    Addressing::Fixed(range.with_host(std::net::Ipv4Addr::from(first))),
                    defined,
                )
            }
            // Nothing derives one: the network hands it out, as every
            // network somebody else runs does unless told otherwise.
            _ => Spanned::new(Addressing::Dhcp, attachment.network.defined),
        });
    };
    match (written.value.as_str(), range) {
        ("pppoe", _) => Err(refused(
            path,
            at(written),
            "networks.address",
            (
                "a session where an address belongs",
                "dhcp, or the machine's fixed address",
            ),
            format!("{:?}", written.value),
            "a PPPoE session is said by its block alone: take `address` out, and write \
             `pppoe:` with the account the provider issued",
        )),
        ("dhcp", _) => Ok(Spanned::new(Addressing::Dhcp, written.defined)),
        (_, _) if many => Err(refused(
            path,
            at(written),
            "networks.address",
            (
                "a fixed address on a class",
                "dhcp: a class's devices are told theirs",
            ),
            format!("{:?}", written.value),
            "every device of a class is the same image: one fixed address would be every \
             device's",
        )),
        (text, Some(_)) if text.contains('/') => Err(refused(
            path,
            at(written),
            "networks.address",
            (
                "a prefix length the network has already",
                "the address alone; its prefix length is the network's range's",
            ),
            format!("{:?}", written.value),
            "the project says the network's range once",
        )),
        (text, Some(range)) => {
            a_host_of(declared, path, written, range)?;
            let host = crate::schema::networks::parse_octets(text).ok_or_else(|| {
                crate::schema::networks::unreadable_address(
                    path,
                    written,
                    &format!("{text}/{}", range.prefix()),
                )
            })?;
            Ok(Spanned::new(
                Addressing::Fixed(range.with_host(std::net::Ipv4Addr::from(host))),
                written.defined,
            ))
        }
        (text, None) => text
            .parse::<Fixed>()
            .map(|fixed| Spanned::new(Addressing::Fixed(fixed), written.defined))
            .map_err(|_| crate::schema::networks::unreadable_address(path, written, text)),
    }
}

/// A machine's address where its `pppoe` block is written: the session's,
/// at the block's account -- the one source of its address there, beside
/// which `address` is refused, and which a class does not dial: every
/// device would log in as one account.
fn dialled(
    path: &str,
    attachment: &Attachment,
    session: &Pppoe,
    many: bool,
) -> Result<Spanned<Addressing>, Error> {
    if let Some(written) = &attachment.address {
        return Err(crate::error::Contradiction {
            path: path.to_owned(),
            problem: format!(
                "two sources of the address on {:?}",
                attachment.network.value
            ),
            primary: crate::error::Anchor {
                file: None,
                location: at(written),
                field: "networks.address".to_owned(),
                note: format!("address: {}", written.value),
            },
            related: vec![crate::error::Anchor {
                file: None,
                location: at(&session.username),
                field: "networks.pppoe".to_owned(),
                note: "a PPPoE session, which hands the address".to_owned(),
            }],
            remedy: "the session hands the machine its address: take `address` out".to_owned(),
        }
        .at());
    }
    if many {
        return Err(refused(
            path,
            at(&session.username),
            "networks.pppoe",
            (
                "a PPPoE session on a class",
                "a single machine's: `instances: one`",
            ),
            format!("a session of {:?}", session.username.value),
            "every device of a class would dial as one account, and a provider lets one \
             session in: make the machine that dials one of its own",
        ));
    }
    Ok(Spanned::new(Addressing::Pppoe, session.username.defined))
}

/// Every machine of a project, assembled, and each that runs a network told
/// of the others on it ([`super::Neighbour`]): what `atomos` reads a project as.
/// `read` is each machine's entry, its file's path as it is said, and the
/// file read ([`image`](super::image)).
///
/// # Errors
///
/// Two machines that provide one network, a tunnel on a network no machine
/// provides, a machine that does not assemble,
/// a fixed address two hosts hold or one in the run its provider hands out,
/// a network with no host left for an address derived from a name, an
/// address asked of a provider that hands none out, one VLAN
/// id on two networks of one site, a subdomain that hides a name of the
/// project's, a hardware address derived for a virtual machine's card that
/// another card of the project has, or a name a network would answer for
/// two things -- and after every other, each field of the files that asks
/// for a part nothing builds yet ([`crate::unbuilt`]).
pub fn assemble_every<'p>(
    project: &'p Project,
    project_path: &str,
    read: Vec<(&'p Entry, String, ImageFile)>,
) -> Result<Vec<(&'p Entry, String, Config)>, Error> {
    whole(assemble_without(project, project_path, read, &[]))
}

/// Every machine of a project assembled as [`assemble_every`] assembles
/// them, and -- where nothing else of the files is refused -- each field
/// of them that asks for a part nothing builds yet beside them, so that a
/// command says every finding of the machines before those refusals
/// (D-20261226-1701; the review of unbuiltfields, finding 1). A command
/// that is given machines with a refusal beside them builds nothing of
/// them.
///
/// # Errors
///
/// As [`assemble_every`], but a part not built where it is all that is
/// refused: that is beside the machines.
pub fn assemble_beside_unbuilt<'p>(
    project: &'p Project,
    project_path: &str,
    read: Vec<(&'p Entry, String, ImageFile)>,
) -> Result<Unbuilt<'p>, Error> {
    assemble_without(project, project_path, read, &[])
}

/// The machines of a project assembled, and what of their files asks for a
/// part nothing builds yet, each refused ([`assemble_beside_unbuilt`]).
pub type Unbuilt<'p> = (
    Vec<(&'p Entry, String, Config)>,
    Vec<crate::unbuilt::Refused>,
);

/// `assembled`, refused where any of its files asks for a part nothing
/// builds yet ([`assemble_every`]).
pub(super) fn whole(
    assembled: Result<Unbuilt<'_>, Error>,
) -> Result<Vec<(&'_ Entry, String, Config)>, Error> {
    let (machines, unbuilt) = assembled?;
    Error::every(unbuilt.into_iter().map(Error::from).collect()).map_or(Ok(machines), Err)
}

/// A machine whose file is refused, as an assembly of the others has it:
/// its entry, its file as it is said, and what its file tells the others,
/// where that reads ([`super::told::facing`]).
pub(super) type Apart<'a, 'f> = (&'a Entry, &'a str, Option<super::told::Seen<'f>>);

/// The machines of `read` assembled as [`assemble_every`] assembles them,
/// where the files of the machines `apart` are refused and so not among
/// them: a site's cluster one of whose members is so is told to none of its
/// members -- none is asked, as each is told of that one
/// ([`super::told::Fact::Cluster`]) -- where [`assemble_every`] refuses a
/// member read without the others. The project's own checks are asked of
/// what is read: of `read` and of what each file of `apart` tells the
/// others, its networks, its fixed addresses and the variables it uses --
/// one that tells nothing may provide any network, and refuses nothing of
/// the project by itself.
///
/// # Errors
///
/// As [`assemble_beside_unbuilt`].
pub(super) fn assemble_without<'p>(
    project: &'p Project,
    project_path: &str,
    read: Vec<(&'p Entry, String, ImageFile)>,
    apart: &[Apart<'_, '_>],
) -> Result<Unbuilt<'p>, Error> {
    // What the files ask for that nothing builds, refused once every other
    // finding of them is said (`crate::unbuilt`): each key they write at a
    // field nothing builds, the project's first and each machine's file
    // once, and what the assembled machines ask of the parts built but for
    // their case.
    let mut written: Vec<crate::unbuilt::Refused> = project
        .unbuilt
        .iter()
        .map(|key| key.refusal(project_path))
        .collect();
    for (_, path, machine) in &read {
        written.extend(machine.unbuilt.iter().map(|key| key.refusal(path)));
    }
    let assembled = match assembled_whole(project, project_path, read, apart) {
        Ok(assembled) => assembled,
        Err(error) => {
            let written = written.into_iter().map(Error::from).collect();
            return Err(Error::several(error, once_each(written)));
        }
    };
    let mut unbuilt: Vec<crate::unbuilt::Refused> =
        crate::unbuilt::of_the_project((project_path, project.telemetry_at), &assembled)
            .into_iter()
            .collect();
    for (_, path, config) in &assembled {
        unbuilt.extend(crate::unbuilt::of_the_machine(path, config));
    }
    unbuilt.extend(written);
    Ok((assembled, once_each(unbuilt)))
}

/// `refusals`, each said once, in their order: a pair's two members are
/// read from one file, and assembled each.
fn once_each<T: std::fmt::Display>(refusals: Vec<T>) -> Vec<T> {
    let mut said: Vec<String> = Vec::with_capacity(refusals.len());
    refusals
        .into_iter()
        .filter(|refusal| {
            let text = refusal.to_string();
            let first = !said.contains(&text);
            said.push(text);
            first
        })
        .collect()
}

/// The machines of `read` assembled as [`assemble_without`] assembles them,
/// every finding of the files said but what nothing builds.
fn assembled_whole<'p>(
    project: &'p Project,
    project_path: &str,
    read: Vec<(&'p Entry, String, ImageFile)>,
    apart: &[Apart<'_, '_>],
) -> Result<Vec<(&'p Entry, String, Config)>, Error> {
    let left_out: BTreeSet<String> = apart
        .iter()
        .map(|(entry, ..)| entry.name.value.to_string())
        .collect();
    let known: BTreeSet<String> = apart.iter().map(|(entry, ..)| entry.known_as()).collect();
    let seen: Vec<(&Entry, &str, &[Attachment])> = apart
        .iter()
        .filter_map(|(entry, file, seen)| Some((*entry, *file, seen.as_ref()?.networks)))
        .collect();
    // A machine's own references first, every one refused at the line that
    // writes it: what is inferred of the project from its machines'
    // networks is inferred only from networks it has.
    let declared = declared_networks(project, &read)?;
    one_provider_each(&read)?;
    let used: Vec<Option<&BTreeSet<String>>> = apart
        .iter()
        .map(|(.., seen)| seen.as_ref().map(|seen| seen.used))
        .collect();
    every_variable_used(project, project_path, &read, &used)?;
    // Every choice written where it applies, every one missing said at once
    // (Q-518, decision 0100).
    let settled = crate::choices::settle(project, project_path, &read)?;
    // What only every machine says -- who provides a network, who ends its
    // tunnel -- is asked where every machine of the project is read, or
    // refused and tells what it provides.
    if read.len() + apart.len() == project.machines.len() {
        let all: Vec<(&Entry, Option<&[Attachment]>)> = read
            .iter()
            .map(|(entry, _, machine)| (*entry, Some(machine.networks.as_slice())))
            .chain(
                apart
                    .iter()
                    .map(|(entry, _, seen)| (*entry, seen.as_ref().map(|seen| seen.networks))),
            )
            .collect();
        the_internet_said_where_nobody_provides(project, project_path, &all)?;
        super::allowances::reach_their_clients(project, project_path, &all)?;
        network_plan::tunnels_ended(project, project_path, &all)?;
    }
    // Before any is assembled, as which hosts are free is every machine's
    // to say; checked with the rest after.
    let attached: Vec<(&Entry, &[Attachment])> = read
        .iter()
        .map(|(entry, _, machine)| (*entry, machine.networks.as_slice()))
        .collect();
    let named = network_plan::addresses_from_names(project, project_path, &attached)?;
    network_plan::handed_where_handed_out(project, &read)?;
    let files: Vec<(&Entry, &str, &ImageFile)> = read
        .iter()
        .map(|(entry, path, machine)| (*entry, path.as_str(), machine))
        .collect();
    let management = plane::managed(project, &files);
    let seats = super::sitesgroup::seats(project, &files);
    // Every machine assembled, each one refused said: one machine's
    // mistake is no reason to keep quiet about another's.
    let mut assembled = Vec::new();
    let mut refused = Vec::new();
    for ((((entry, path, machine), declared), told), chosen) in read
        .into_iter()
        .zip(declared)
        .zip(named.into_iter().zip(management))
        .zip(settled.machines)
    {
        match assemble_one(
            project,
            project_path,
            (entry, machine, chosen),
            (&path, &declared),
            told,
        ) {
            Ok(config) => assembled.push((entry, path, config)),
            // A router pair's two machines are assembled from one file: a
            // refusal of that file is said once.
            Err(error) => {
                let said = error.to_string();
                if !refused.iter().any(|one: &Error| one.to_string() == said) {
                    refused.push(error);
                }
            }
        }
    }
    if let Some(refused) = Error::every(refused) {
        return Err(refused);
    }
    network_plan::addresses_held_once(project, project_path, &assembled, &seen)?;
    let on: Vec<(&Entry, &[Attachment])> = seen
        .iter()
        .map(|(entry, _, networks)| (*entry, *networks))
        .collect();
    network_plan::vlans_apart_on_each_site(project, project_path, &assembled, &on)?;
    network_plan::subdomains_hide_no_name(project, project_path, &assembled)?;
    guests::addresses_held_once(&assembled)?;
    pair::partnered(&mut assembled);
    cluster::clustered(project, project_path, &mut assembled, &left_out)?;
    introduce::introduce(&mut assembled)?;
    links::linked(project, project_path, &mut assembled)?;
    super::sitesgroup::seated((project, project_path), &seats, &mut assembled)?;
    backups::derived(
        project,
        project_path,
        settled.backup.as_ref(),
        &mut assembled,
    )?;
    introduce::told_what_they_open(&mut assembled)?;
    if assembled.len() + apart.len() == project.machines.len() {
        super::allowances::held_by_a_resolver(project, project_path, &assembled, &known)?;
        // Each network's controls judged over every machine assembled
        // (CD-F6 (a)): only where every machine is read or set apart.
        controls::one_holder_each(project_path, &assembled)?;
    }
    // Last, as what a machine is depended on for is all of the above.
    crate::single_points::derived(project, project_path, &mut assembled, apart.is_empty());
    for (_, path, config) in &assembled {
        crate::coherence::told_a_resolver(path, config)?;
        crate::coherence::a_network_s_ceilings_have_connections_to_hold(path, config)?;
    }
    Ok(assembled)
}
