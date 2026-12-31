// SPDX-License-Identifier: Apache-2.0

//! The project-wide check: a project file held to its own terms -- its
//! names, its sites, its networks and its machines -- and the machines'
//! files held together, where what one machine writes depends on another's.

use std::collections::{BTreeMap, BTreeSet};

use atomos_brake::kept::NAME;
use atomos_yaml::Spanned;

use super::{
    Attachment, DEVICE, Entry, ImageFile, Instances, Project, ProjectNetwork, Site, cluster,
    metadata, network_plan, pair, refused,
};
use crate::error::Error;
use crate::schema::networks::{Isolation, Served};
use crate::schema::units::{self, NETWORK_NAME};
use crate::schema::variables::Variable;
use crate::schema::{Config, at};

/// A network's `isolation: clients` refused: atomos's standard, written
/// only to depart from it (Q-492, decision 0100), as `dnssec: true` is.
fn isolation_unwritten(path: &str, network: &ProjectNetwork) -> Result<(), Error> {
    let Some(isolation) = network
        .isolation
        .as_ref()
        .filter(|isolation| isolation.value == Isolation::Clients)
    else {
        return Ok(());
    };
    Err(refused(
        path,
        at(isolation),
        "networks.isolation",
        (
            "the standard written: a network keeps its clients apart without it",
            "no `isolation`, or `isolation: none` for clients that reach each other",
        ),
        "isolation: clients".to_owned(),
        "take it out: atomos's standard is written only to depart from it (Q-492, decision \
         0100)",
    ))
}

/// A network's `without` (roadmap M3.172), a narrowing of what its provider
/// serves there: a list that leaves something out, each service once, never
/// DHCP -- whose run, `dhcp`, says whether addresses are handed out and
/// which, so that leaving the run out is the one way to leave DHCP out --,
/// and no `subdomain` beside DNS left out, whose names nobody of atomos's
/// would answer (§11b).
fn without_said_once(path: &str, network: &ProjectNetwork) -> Result<(), Error> {
    let Some(without) = &network.without else {
        return Ok(());
    };
    if without.value.is_empty() {
        return Err(refused(
            path,
            at(without),
            "networks.without",
            (
                "a list that leaves nothing out",
                "no `without`, or what its provider leaves out: dns, ntp",
            ),
            "without: []".to_owned(),
            "take it out: absent, its provider serves every service atomos serves on a network",
        ));
    }
    crate::schema::once(path, &without.value, "networks.without", "service")?;
    if let Some(dhcp) = without
        .value
        .iter()
        .find(|service| service.value == Served::Dhcp)
    {
        return Err(refused(
            path,
            at(dhcp),
            "networks.without",
            (
                "DHCP left out by its name",
                "DHCP left out by leaving out the network's `dhcp`",
            ),
            "without: [dhcp]".to_owned(),
            "take `dhcp` out of `without`, and leave out the network's `dhcp` instead: its run \
             says whether its provider hands addresses out, and which",
        ));
    }
    // A service left in with one it needs left out: what one needs comes
    // with it, or neither stays (20:21).
    let needed = Served::EVERY
        .into_iter()
        .filter(|service| !network.without(*service))
        .find_map(|service| {
            let (need, why) = service.need()?;
            let left_out = without.value.iter().find(|written| written.value == need)?;
            Some((service, need, why, left_out))
        });
    if let Some((service, need, why, left_out)) = needed {
        return Err(refused(
            path,
            at(left_out),
            "networks.without",
            (
                "a service left in whose need is left out",
                "both left out, or neither",
            ),
            format!("without: [{}]", need.word()),
            &format!(
                "{} needs {} on the network -- {why}: leave both out, `without: [{}, {}]`, or \
                 keep `{}`, taking it out of `without` (a network that names the resolver its \
                 machines ask instead is roadmap M3.361)",
                service.word(),
                need.word(),
                need.word(),
                service.word(),
                need.word()
            ),
        ));
    }
    if let Some(subdomain) = network
        .subdomain
        .as_ref()
        .filter(|_| network.without(Served::Dns))
    {
        return Err(refused(
            path,
            at(subdomain),
            "networks.subdomain",
            (
                "names on a network whose provider answers no names",
                "no `subdomain` where `without` names dns",
            ),
            format!("subdomain: {}", subdomain.value),
            "take it out: its names would be answered by the resolver `without` leaves out, \
             and nobody of atomos's answers them",
        ));
    }
    Ok(())
}

impl Project {
    /// Its fields on their own terms.
    pub(super) fn check(&self, path: &str) -> Result<(), Error> {
        units::named(path, "name", &self.name, NAME, "names the project")?;
        if let Some(description) = &self.description {
            crate::schema::validate_description(path, description)?;
        }
        metadata::check(self, path)?;
        if let Some(domain) = &self.domain {
            crate::schema::validate_domain(path, domain)?;
        }
        self.check_sites(path)?;
        self.check_networks(path)?;
        self.check_machines(path)?;
        self.check_host_keys(path)?;
        cluster::check(self, path)?;
        self.names_apart(path)?;
        self.check_links(path)?;
        self.check_plane(path)?;
        if let Some(backup) = &self.backup {
            crate::schema::backup::validate_settings(path, &backup.value)?;
        }
        if let Some(time) = &self.time {
            crate::schema::time::validate(path, time)?;
        }
        if let Some(retention) = &self.retention {
            // The backups' period reaches from the days between two backups,
            // a day where `backup.every` is not written.
            let every = self
                .backup
                .as_ref()
                .and_then(|backup| backup.value.every.as_ref())
                .map_or(1, |every| every.value.days());
            retention.value.validate(path, every)?;
        }
        if let Some(threats) = &self.threats {
            crate::schema::threats::validate(path, threats)?;
        }
        if let Some(location) = &self.location {
            crate::schema::location::validate(path, location)?;
        }
        if let Some(telemetry) = &self.telemetry {
            crate::schema::telemetry::validate(path, telemetry)?;
            let domain = self.telemetry_has_a_domain(path, telemetry)?;
            crate::schema::telemetry::validate_receiver(path, telemetry, domain)?;
        }
        self.with_places(|places| {
            crate::schema::administrators::validate(
                path,
                &self.administrators,
                self.recovery.as_ref(),
                places,
            )
        })?;
        if let Some(recovery) = &self.recovery {
            crate::schema::recovery::validate(path, recovery, &self.administrators)?;
        }
        crate::coherence::acknowledge::validate(path, &self.acknowledge)?;
        if let Some(cache) = &self.cache {
            crate::schema::cache::validate(path, cache)?;
        }
        if let Some(brake) = &self.brake {
            crate::schema::brake::validate(path, brake)?;
        }
        if let Some(passwords) = &self.passwords {
            crate::schema::passwords::validate(path, passwords)?;
        }
        crate::schema::roles::validate(path, &self.roles)?;
        let networks: Vec<&str> = self
            .networks
            .iter()
            .map(|network| network.name.value.as_str())
            .collect();
        let known: Vec<String> = self.machines.iter().map(Entry::known_as).collect();
        let machines: Vec<&str> = known.iter().map(String::as_str).collect();
        crate::schema::dns::validate_allowances(path, &self.allowances, &networks, &machines)?;
        let time_servers: Vec<&str> = self
            .time
            .iter()
            .flat_map(|time| time.value.named())
            .map(|(_, name)| name)
            .collect();
        crate::schema::cryptography::validate(path, &self.cryptographic_exceptions, &time_servers)?;
        self.check_tests(path)
    }

    /// `telemetry` in a project with a domain, which it answers: each
    /// machine proves who it is to the receiver with the internal CA's
    /// certificate for its name under the domain, and the CA vouches for
    /// names under the domain and no others (Q-134).
    fn telemetry_has_a_domain(
        &self,
        path: &str,
        telemetry: &Spanned<crate::schema::telemetry::Telemetry>,
    ) -> Result<&str, Error> {
        if let Some(domain) = &self.domain {
            return Ok(&domain.value);
        }
        Err(crate::error::Invalid {
            path: path.to_owned(),
            location: at(telemetry),
            field: "telemetry".to_owned(),
            problem: "a receiver of telemetry in a project with no domain".to_owned(),
            expected: "a `domain:` beside it".to_owned(),
            found: "no domain".to_owned(),
            remedy: "write the project's domain: each machine proves who it is to the receiver \
                     with the internal CA's certificate for its name under the domain, which is \
                     all the CA vouches for"
                .to_owned(),
        }
        .at())
    }

    /// A machine and a network of one name: a name is one thing's, and a
    /// reference to either is never in doubt (Q-331).
    fn names_apart(&self, path: &str) -> Result<(), Error> {
        let Some((machine, network)) = self.machines.iter().find_map(|entry| {
            Some((
                entry,
                self.networks
                    .iter()
                    .find(|network| network.name.value == entry.name.value)?,
            ))
        }) else {
            return Ok(());
        };
        Err(crate::error::Contradiction {
            path: path.to_owned(),
            problem: format!("{:?} names a machine and a network", machine.name.value),
            primary: crate::error::Anchor {
                file: None,
                location: at(&machine.name),
                field: "machines.name".to_owned(),
                note: format!("the machine {:?}", machine.name.value),
            },
            related: vec![crate::error::Anchor {
                file: None,
                location: at(&network.name),
                field: "networks.name".to_owned(),
                note: format!("the network {:?}", network.name.value),
            }],
            remedy: "rename one of them: a name is one thing's, wherever it is referred to"
                .to_owned(),
        }
        .at())
    }

    /// A test that names a router pair as the machine that asks it or is
    /// asked it, refused: which member that is, is not built yet.
    fn no_pair_named(
        &self,
        path: &str,
        test: &crate::schema::operator_tests::Test,
    ) -> Result<(), Error> {
        let named_pair = [test.by.as_ref(), test.on.as_ref()]
            .into_iter()
            .flatten()
            .find(|named| {
                self.machines.iter().any(|entry| {
                    entry.name.value == named.value && entry.instances.value == Instances::Pair
                })
            });
        let Some(named) = named_pair else {
            return Ok(());
        };
        Err(refused(
            path,
            at(named),
            if test.by.as_ref() == Some(named) {
                "tests.by"
            } else {
                "tests.on"
            },
            ("a router pair named by a test", "a single machine"),
            format!("{:?}, `instances: pair`", named.value),
            "a pair is two machines, and which of them a test asks or is asked of is not built \
             yet (roadmap M5.5): its own claims test it on both members",
        ))
    }

    /// Its tests: each of one of its machines, named by `on`, and asked from
    /// a network -- or on the machine, as its own tests are. What a test is
    /// on its own terms, and against the machine it is of, the machine's
    /// check says, of the lines here. A test asked by a machine, `machine`
    /// naming it, is that machine's to ask, of a single machine `on` names
    /// where its kind does not say.
    fn check_tests(&self, path: &str) -> Result<(), Error> {
        let machines = || {
            self.machines
                .iter()
                .map(|entry| entry.name.value.to_string())
                .collect::<Vec<_>>()
                .join(", ")
        };
        for test in &self.tests {
            // A machine and a network never share a name (`names_apart`), so
            // a machine named where a network belongs is no guess -- in the
            // test, or in a check among its steps.
            let checks = test.checks();
            if let Some(from) = checks.iter().find_map(|check| {
                check.from.as_ref().filter(|from| {
                    self.machines
                        .iter()
                        .any(|entry| entry.name.value == from.value)
                })
            }) {
                return Err(refused(
                    path,
                    at(from),
                    "tests.from",
                    (
                        "a machine where the network a test is asked from belongs",
                        "a network of the project",
                    ),
                    format!("{:?}, a machine", from.value),
                    &format!(
                        "a test a machine asks names it with `by: {}`; `from` names the \
                         network the prober stands on",
                        from.value
                    ),
                ));
            }
            if let Some(asking) = &test.by
                && self.asked_from_a_machine(test).is_none()
            {
                return Err(refused(
                    path,
                    at(asking),
                    "tests.by",
                    ("a machine the project does not have", "one of its machines"),
                    format!("{:?}; its machines are {}", asking.value, machines()),
                    "name the machine of the project's `machines` that asks the test",
                ));
            }
            let asked_from_a_machine = self.asked_from_a_machine(test).is_some();
            self.no_pair_named(path, test)?;
            if asked_from_a_machine {
                crate::schema::operator_tests::validate_asked(path, test)?;
            }
            let Some(on) = &test.on else {
                if asked_from_a_machine {
                    continue;
                }
                return Err(refused(
                    path,
                    at(&test.name),
                    "tests.on",
                    (
                        "a project's test of no machine",
                        "`on`, the machine it is a test of",
                    ),
                    format!("{:?}", test.name.value),
                    &format!(
                        "a test is asked of a machine; the project's are {}",
                        machines()
                    ),
                ));
            };
            let Some(entry) = self
                .machines
                .iter()
                .find(|entry| entry.name.value == on.value)
            else {
                return Err(refused(
                    path,
                    at(on),
                    "tests.on",
                    ("a machine the project does not have", "one of its machines"),
                    format!("{:?}; its machines are {}", on.value, machines()),
                    "name a machine of the project's `machines`",
                ));
            };
            if asked_from_a_machine && entry.instances.value == Instances::Many {
                return Err(refused(
                    path,
                    at(on),
                    "tests.on",
                    (
                        "a class's port asked by its name",
                        "a single machine, whose name its network's provider answers",
                    ),
                    format!("{:?}, a class", on.value),
                    "a class's devices are any number of machines and no one name: ask a \
                     single machine's port",
                ));
            }
        }
        Ok(())
    }

    fn check_sites(&self, path: &str) -> Result<(), Error> {
        let names: Vec<Spanned<String>> = self.sites.iter().map(|site| site.name.clone()).collect();
        crate::schema::once(path, &names, "sites.name", "site")?;
        for site in &self.sites {
            units::named(
                path,
                "sites.name",
                &site.name,
                NAME,
                "names a place machines are at",
            )?;
            // The machine's checks, said of the field as this file writes it.
            let site_s = |error: Error| error.refielded(|field| format!("sites.{field}"));
            crate::schema::system::validate_timezone(path, &site.timezone).map_err(site_s)?;
            if let Some(country) = &site.country {
                crate::schema::system::validate_country(path, country).map_err(site_s)?;
            }
            if let Some(position) = &site.position {
                crate::schema::location::validate_position(path, "sites.position", position)?;
            }
            crate::schema::location::validate_rooms(path, &site.rooms)?;
        }
        Ok(())
    }

    /// A network's subdomain is below the project's domain, which this file
    /// says or does not: whether a machine provides the network yet or not.
    fn below_the_domain(&self, path: &str, subdomain: &Spanned<String>) -> Result<(), Error> {
        if self.domain.is_some() {
            return Ok(());
        }
        Err(refused(
            path,
            at(subdomain),
            "networks.subdomain",
            (
                "a subdomain and no domain to place it under",
                "a domain on the project",
            ),
            format!("{:?} below nothing", subdomain.value),
            "a subdomain is placed under the project's `domain`, so there has to be one",
        ))
    }

    /// Its networks, each on its own terms and against each other: names,
    /// ranges and subdomains each one network's. A VLAN id is one network's
    /// among those a site's machines are on, which their files say: checked
    /// once they are read ([`super::assemble_every`]).
    fn check_networks(&self, path: &str) -> Result<(), Error> {
        let names: Vec<Spanned<String>> = self
            .networks
            .iter()
            .map(|network| network.name.clone())
            .collect();
        crate::schema::once(path, &names, "networks.name", "network")?;
        for network in &self.networks {
            units::named(
                path,
                "networks.name",
                &network.name,
                NETWORK_NAME,
                "becomes an interface's name",
            )?;
            if let Some(vlan) = &network.vlan {
                crate::schema::networks::validate_vlan(path, vlan)?;
            }
            if let Some(subdomain) = &network.subdomain {
                crate::schema::networks::validate_label(path, subdomain, "networks.subdomain")?;
                self.below_the_domain(path, subdomain)?;
            }
            if let Some(wifi) = &network.wifi {
                crate::schema::networks::validate_ssid(path, &wifi.ssid)?;
            }
            if let Some(dhcp) = &network.dhcp {
                crate::schema::networks::validate_range(path, dhcp)?;
            }
            isolation_unwritten(path, network)?;
            without_said_once(path, network)?;
            if let Some(range) = &network.range
                && !crate::schema::networks::a_range(&range.value)
            {
                return Err(refused(
                    path,
                    at(range),
                    "networks.range",
                    (
                        "not a network's range",
                        "its first address and prefix length, no host bit set, a /30 at the \
                         most: 192.168.10.0/24",
                    ),
                    format!("{:?}", range.value),
                    "a machine's own address on it is the machine's to say, beside the network \
                     it is on",
                ));
            }
            if let (Some(dhcp), Some(range)) = (&network.dhcp, &network.range)
                && let (Some(network), Some((first, last))) = (
                    crate::schema::networks::parse_cidr(&range.value),
                    crate::schema::networks::parse_range(&dhcp.value),
                )
            {
                let inside = |address: u32| network.holds(address.into());
                if !inside(first)
                    || !inside(last)
                    || first == u32::from(network.first())
                    || last == u32::from(network.last())
                {
                    return Err(refused(
                        path,
                        at(dhcp),
                        "networks.dhcp",
                        (
                            "addresses handed out that are not the network's",
                            "a run of host addresses inside the network's range",
                        ),
                        format!("{:?} in {}", dhcp.value, range.value),
                        "every address handed out is one a host on the network can hold",
                    ));
                }
            }
            if let (Some(dhcp), None) = (&network.dhcp, &network.range) {
                return Err(refused(
                    path,
                    at(dhcp),
                    "networks.dhcp",
                    (
                        "addresses handed out of a range nobody declared",
                        "dhcp beside the network's range",
                    ),
                    format!("{:?}", dhcp.value),
                    "write the network's range, which the run of addresses is in",
                ));
            }
        }
        network_plan::ranges_apart(self, path)?;
        network_plan::subdomains_apart(self, path)
    }

    fn check_machines(&self, path: &str) -> Result<(), Error> {
        if self.machines.is_empty() {
            return Err(refused(
                path,
                at(&self.name),
                "machines",
                ("a project with no machine", "a machine at least"),
                "no machine".to_owned(),
                "a project is the machines it builds; `atomos init` writes one",
            ));
        }
        let names: Vec<Spanned<crate::name::MachineName>> = self
            .machines
            .iter()
            .map(|machine| machine.name.clone())
            .collect();
        crate::schema::once(path, &names, "machines.name", "machine")?;
        for machine in &self.machines {
            // A class's devices each add their own digits to its name: it
            // leaves room for them.
            let (longest, becomes) = match machine.instances.value {
                Instances::One => (
                    NAME,
                    "is the machine's host name, and its files' and its image's",
                ),
                Instances::Many => (
                    NAME - DEVICE.len(),
                    "is each device's host name, a dash and eight digits of its own after it",
                ),
                Instances::Pair => (
                    pair::LONGEST,
                    "is the pair's name, and each member's with `-a` or `-b` after it",
                ),
            };
            // The name's syntax is its host name's (Q-273), checked as one.
            let host_name = Spanned::new(
                machine.name.value.host_name().to_owned(),
                machine.name.defined,
            );
            units::named(path, "machines.name", &host_name, longest, becomes)?;
            if let Some(file) = &machine.file {
                let fine = file.value.ends_with(".atomos.yaml")
                    && !file.value.starts_with('/')
                    && !file.value.split('/').any(|part| part == "..");
                if !fine {
                    return Err(refused(
                        path,
                        at(file),
                        "machines.file",
                        (
                            "not a machine's file in the project",
                            "a path in the project's directory, ending in .atomos.yaml",
                        ),
                        format!("{:?}", file.value),
                        "a machine's file is the project's: beside the project file, or below it",
                    ));
                }
            }
            let site = self.site_of(path, machine)?;
            check_room(path, site, machine)?;
        }
        Ok(())
    }
}

/// Check the room a machine's entry names, where it names one: one of the
/// rooms of the site it is at. The room is a failure domain, the project's
/// data for the placement and the risk analysis (M12.68), and never a
/// source of where an application is told the machine is (decision 0201,
/// amended 2026-12-22).
///
/// # Errors
///
/// [`Error::Invalid`] at a room its site does not have, or at a room named
/// by a machine at no site.
fn check_room(path: &str, site: Option<&Site>, machine: &Entry) -> Result<(), Error> {
    let Some(named) = &machine.room else {
        return Ok(());
    };
    let rooms = site.map_or(&[][..], |site| &site.rooms[..]);
    if rooms.iter().any(|room| room.name.value == named.value) {
        return Ok(());
    }
    let known: Vec<&str> = rooms.iter().map(|room| room.name.value.as_str()).collect();
    Err(refused(
        path,
        at(named),
        "machines.room",
        (
            "a room its site does not have",
            "one of the rooms of the site it is at",
        ),
        if known.is_empty() {
            format!("{:?}; its site has no rooms", named.value)
        } else {
            format!("{:?}; the rooms are {}", named.value, known.join(", "))
        },
        "declare the room under its site's `rooms`, or name one that is there",
    ))
}

/// Every variable used (decision 0282, T4): a machine's in its file, and a
/// project's in its file or in a machine's -- which only every machine read
/// can say. A variable nothing uses is a command run, or a file read, for
/// nothing, and most often the half of a misspelt name.
pub(super) fn every_variable_used(
    project: &Project,
    project_path: &str,
    read: &[(&Entry, String, ImageFile)],
    apart: &[Option<&BTreeSet<String>>],
) -> Result<(), Error> {
    for (_, path, machine) in read {
        if let Some(unused) = machine
            .variables
            .iter()
            .find(|variable| !machine.used.contains(&variable.value.name.value))
        {
            return Err(unused_variable(path, unused, "in this file"));
        }
    }
    // Asked where every machine's file is read, or tells the others what
    // it uses: one that does not read at all may use any.
    let apart: Option<Vec<&BTreeSet<String>>> = apart.iter().copied().collect();
    let Some(apart) = apart.filter(|apart| read.len() + apart.len() == project.machines.len())
    else {
        return Ok(());
    };
    let unused = project.variables.iter().find(|variable| {
        let name = &variable.value.name.value;
        !project.used.contains(name)
            && read
                .iter()
                .all(|(_, _, machine)| !machine.used.contains(name))
            && apart.iter().all(|used| !used.contains(name))
    });
    unused.map_or(Ok(()), |unused| {
        Err(unused_variable(
            project_path,
            unused,
            "in the project's file or in any machine's file of it",
        ))
    })
}

/// The refusal of a variable nothing uses `where`.
fn unused_variable(path: &str, variable: &Spanned<Variable>, place: &str) -> Error {
    let name = &variable.value.name;
    crate::error::Invalid {
        path: path.to_owned(),
        location: crate::schema::at(name),
        field: "variables.name".to_owned(),
        problem: "a variable nothing uses".to_owned(),
        expected: format!("`${{{}}}` {place}", name.value),
        found: format!("{:?}, used nowhere", name.value),
        remedy: "use it, or delete it: a value nothing reads is a file read or a command run \
                 for nothing, and most often the half of a name misspelt where it is used"
            .to_owned(),
    }
    .at()
}

/// Each machine an allowance of the project names one whose resolver asks
/// upstream, where the threat feeds refuse and the allowance lets a name
/// through (decision 0089, as amended 2026-12-25): on a machine that asks
/// nobody upstream -- one that runs no resolver of its own, or answers only
/// the project's names -- nothing is refused, so an allowance that names
/// only it lifts nothing, a line that reads as a protection lifted.
///
/// # Errors
///
/// [`Error::Invalid`] at the first machine so named, in the project file.
pub(super) fn allowances_held_by_a_resolver(
    project: &Project,
    project_path: &str,
    assembled: &[(&Entry, String, Config)],
    apart: &BTreeSet<String>,
) -> Result<(), Error> {
    // A machine whose file is refused is told the allowance as a fact of
    // its file's, which stops what is told it ([`super::told::Fact`]).
    for machine in project
        .allowances
        .iter()
        .flat_map(|allowance| &allowance.machines)
        .filter(|machine| !apart.contains(&machine.value))
    {
        let asks_upstream = assembled.iter().any(|(_, _, config)| {
            config.known_as() == machine.value && config.forwards_to().is_some()
        });
        if !asks_upstream {
            return Err(refused(
                project_path,
                at(machine),
                "allowances.machines",
                (
                    "a machine whose resolver asks no resolver upstream: no threat feed \
                     refuses a name there, so the allowance lets nothing through on it",
                    "a machine that serves a network and names its resolvers in `dns.upstream`",
                ),
                format!("{:?}", machine.value),
                "name the machine whose resolver the clients ask -- the router of their \
                 network -- or leave `machines` out to let the name through on every \
                 machine that asks upstream",
            ));
        }
    }
    Ok(())
}

/// Each network an allowance of the project names served by a machine
/// the allowance holds on (decision 0089, as amended 2026-12-25): one
/// whose clients no resolver of its machines serves is let through
/// nowhere, a line that reads as a protection lifted and lifts none.
///
/// # Errors
///
/// [`Error::Invalid`] at the first network so named, in the project file.
pub(super) fn allowances_reach_their_clients(
    project: &Project,
    project_path: &str,
    machines: &[(&Entry, Option<&[Attachment]>)],
) -> Result<(), Error> {
    for allowance in &project.allowances {
        let held_on = |entry: &Entry| {
            allowance.machines.is_empty()
                || allowance
                    .machines
                    .iter()
                    .any(|machine| machine.value == entry.known_as())
        };
        // A network whose `without` leaves its DNS out has its clients ask
        // no resolver of the project's (roadmap M3.172).
        let resolved = |name: &str| {
            !project
                .networks
                .iter()
                .any(|declared| declared.name.value == name && declared.without(Served::Dns))
        };
        if let Some(network) = allowance
            .networks
            .iter()
            .find(|network| !resolved(&network.value))
        {
            return Err(refused(
                project_path,
                at(network),
                "allowances.networks",
                (
                    "a network whose DNS is left out: its clients ask no resolver of the \
                     project's, so none lets the name through for them",
                    "a network whose provider serves its names",
                ),
                format!("{:?}", network.value),
                "take the network out of the allowance, or `dns` out of the network's \
                 `without`; where its clients ask a resolver of somebody else's, the \
                 allowance is theirs to make",
            ));
        }
        let unserved = allowance.networks.iter().find(|network| {
            !machines.iter().any(|(entry, networks)| {
                held_on(entry) && super::network_plan::may_provide(*networks, &network.value)
            })
        });
        if let Some(network) = unserved {
            return Err(refused(
                project_path,
                at(network),
                "allowances.networks",
                (
                    "a network no machine the allowance holds on serves: its clients ask \
                     no resolver it lets the name through on",
                    "a network one of the allowance's machines provides",
                ),
                format!("{:?}", network.value),
                "name the networks whose provider is among the allowance's `machines`, or \
                 name that provider under `machines`; where the network's resolver is \
                 somebody else's, the allowance is theirs to make",
            ));
        }
    }
    Ok(())
}

/// A network no machine of the project provides says what only its
/// provider can know, and nothing only its provider acts on.
///
/// What the internet is to it is said (D4, D5): only its provider can know
/// it, and that is somebody else. Unsaid, `none` would be the less careful
/// answer -- a machine's openings are narrowed to the network's subnet only
/// where the internet is behind it -- and `outbound` would route the machine
/// out where nothing may lead. Where a machine of the project provides the
/// network, its absence means `none`: the provider's other networks are what
/// lead out.
///
/// Its `subdomain`, `isolation`, `rate`, `upload`, `download`,
/// `connections`, `dhcp` and `without` are refused (§11b): its names, its
/// clients kept apart and held to their share, its addresses handed out
/// and what of all that is served there are its provider's to serve, and no
/// machine of the project is, so each would be
/// read and dropped -- `isolation: none` written, and clients kept apart or
/// not by somebody else.
///
/// # Errors
///
/// [`Error::Invalid`] at the network's name in the project file, or at the
/// field only its provider acts on.
pub(super) fn the_internet_said_where_nobody_provides(
    project: &Project,
    project_path: &str,
    machines: &[(&Entry, Option<&[Attachment]>)],
) -> Result<(), Error> {
    for network in &project.networks {
        let provided = machines
            .iter()
            .any(|(_, networks)| super::network_plan::may_provide(*networks, &network.name.value));
        if provided {
            continue;
        }
        if network.internet.is_none() {
            return Err(refused(
                project_path,
                at(&network.name),
                "networks.internet",
                (
                    "a network nobody in the project provides, and nothing says what the \
                     internet is to it",
                    "`internet: none`, `outbound` or `exposed`",
                ),
                format!("{:?} with no `internet`", network.name.value),
                "say it: `none` where the internet is not on it, `outbound` where it is \
                 behind it -- a router of somebody else's -- and `exposed` where it reaches \
                 into it. Only its provider knows, and that is not a machine of this project",
            ));
        }
        let served = [
            ("subdomain", network.subdomain.as_ref().map(at)),
            ("isolation", network.isolation.as_ref().map(at)),
            ("rate", network.rate.as_ref().map(at)),
            ("upload", network.upload.as_ref().map(at)),
            ("download", network.download.as_ref().map(at)),
            ("connections", network.connections.as_ref().map(at)),
            ("dhcp", network.dhcp.as_ref().map(at)),
            ("without", network.without.as_ref().map(at)),
        ];
        if let Some((field, location)) = served
            .into_iter()
            .find_map(|(field, location)| location.map(|location| (field, location)))
        {
            return Err(refused(
                project_path,
                location,
                &format!("networks.{field}"),
                (
                    "a field only the network's provider acts on, on a network nobody in the \
                     project provides",
                    "no such field, or a machine of the project with `role: provider` on it",
                ),
                format!("`{field}` on {:?}", network.name.value),
                "leave it out: its provider is somebody else, and no machine of this project \
                 serves the network's names, keeps its clients apart or hands out its \
                 addresses -- or give the network a provider among the project's machines",
            ));
        }
    }
    Ok(())
}

/// One provider of each network: two machines that both run one -- both
/// hand out its addresses, both answer for its names -- are a riddle in
/// operation, and refused here, naming both.
///
/// # Errors
///
/// [`Error::Contradiction`] naming both machines' lines.
pub fn one_provider_each(machines: &[(&Entry, String, ImageFile)]) -> Result<(), Error> {
    let mut providers: BTreeMap<&str, (&str, &Attachment)> = BTreeMap::new();
    for (entry, path, machine) in machines {
        // The members of a pair provide its networks together: one provider,
        // by the pair's name.
        let name = entry
            .pair
            .as_ref()
            .map_or(entry.name.value.host_name(), |membership| {
                membership.pair.value.as_str()
            });
        for attachment in &machine.networks {
            if !attachment.provides() {
                continue;
            }
            // One machine on a network twice is that machine's file naming
            // it twice, which its own check says.
            if let Some((first, earlier)) =
                providers.insert(&attachment.network.value, (name, attachment))
                && first != name
            {
                return Err(crate::error::Contradiction {
                    path: path.clone(),
                    problem: format!(
                        "two machines provide {:?}: {name} and {first}",
                        attachment.network.value
                    ),
                    primary: crate::error::Anchor {
                        file: None,
                        location: at(&attachment.role()),
                        field: "networks.role".to_owned(),
                        note: format!("{name} provides it"),
                    },
                    related: vec![crate::error::Anchor {
                        file: None,
                        location: at(&earlier.role()),
                        field: format!("{first}'s networks.role"),
                        note: "and so does this machine".to_owned(),
                    }],
                    remedy: "one machine runs a network -- its addresses, its names, its clock; \
                             the other is a consumer on it"
                        .to_owned(),
                }
                .at());
            }
        }
    }
    Ok(())
}
