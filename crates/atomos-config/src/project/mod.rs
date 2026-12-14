// SPDX-License-Identifier: Apache-2.0

//! A project: what several machines share, and each machine's own file
//! (round 15, [projects](../../../../docs/planning/projects.md)).
//!
//! The project file, `atomos.project.yaml`, holds the domain, the sites, the
//! networks and the list of machines; each machine's file holds that machine
//! alone. Everything after the check reads one machine at a time, so a
//! machine's configuration is **assembled** here from its entry, its file and
//! the project's blocks it is on -- [`assemble`] -- and the rest of atomos
//! reads it as it always read one.

mod introduce;
mod links;
mod network_plan;

use std::collections::BTreeMap;

use serde::Deserialize;
use serde_saphyr::Spanned;

use crate::error::{Error, Location};
use crate::schema::acknowledge::Acknowledgement;
use crate::schema::networks::{Clients, Dhcp, Internet, Network, Pppoe, Role, Wifi};
use crate::schema::units::{self, NAME, NETWORK_NAME};
use crate::schema::variables::Variable;
use crate::schema::{Config, at};

pub use introduce::{NamedBy, Neighbour, Trust};
pub use links::{Link, LinkEnd, LinkPeer};
pub use network_plan::{AddressFromName, HeldBefore};

/// The project file's name, one in a project's directory.
pub const FILE: &str = "atomos.project.yaml";

/// What each device of a class adds to the class's name to make its host
/// name (Q-273): a dash, and eight digits that `atomos-init` fills from the
/// device's machine ID at every boot.
pub const DEVICE: &str = "-????????";

/// The project file.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Project {
    /// The project's name.
    pub name: Spanned<String>,
    /// Every former spelling the project file was read with, translated
    /// (Q-331), which each of its machines says.
    #[serde(skip)]
    pub translated: Vec<crate::schema::former::Translated>,
    /// For a human reader.
    #[serde(default)]
    pub description: Option<Spanned<String>>,
    /// Values looked up before the file is read, for this file alone.
    #[serde(default)]
    pub variables: BTreeMap<String, Spanned<Variable>>,
    /// The one name the instance answers to, inside and out.
    #[serde(default)]
    pub domain: Option<Spanned<String>>,
    /// The places the machines are.
    pub sites: Vec<Site>,
    /// Every network, once.
    #[serde(default)]
    pub networks: Vec<ProjectNetwork>,
    /// Every machine: its name, file, site and how many there are.
    pub machines: Vec<Entry>,
    /// What the project knows it is warned of: each a warning raised at a
    /// line of this file, for any of its machines -- what a machine's own
    /// lines raise is acknowledged in its file.
    #[serde(default)]
    pub acknowledge: Vec<Acknowledgement>,
    /// Tests of its machines, each saying which with `on` (round 15).
    #[serde(default)]
    pub tests: Vec<crate::schema::operator_tests::Test>,
    /// `WireGuard` between two sites' machines, each declared once (round
    /// 15, Q-274).
    #[serde(default)]
    pub links: Vec<Link>,
    /// Where the project's machines back up, each named once (round 15,
    /// Q-297).
    #[serde(default)]
    pub backups: Vec<crate::schema::backup::Destination>,
    /// The project's administrators, each with their key: the one list of
    /// who is one (decision 0057).
    #[serde(default)]
    pub administrators: Vec<crate::schema::administrators::Administrator>,
    /// The project's one recovery key (Q-384): its public half, who vouched
    /// for it, and every use of it.
    #[serde(default)]
    pub recovery: Option<crate::schema::recovery::Recovery>,
    /// Where its machines take a newer version of themselves from (decision
    /// 0067).
    #[serde(default)]
    pub update: Option<crate::schema::update::Update>,
}

/// A place machines are at.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Site {
    /// Its name.
    pub name: Spanned<String>,
    /// The clock of every machine at it.
    pub timezone: Spanned<String>,
    /// Where the timezone does not settle which country it is in.
    #[serde(default)]
    pub country: Option<Spanned<String>>,
}

/// A network, as the project declares it: what is the network's own.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectNetwork {
    /// Its name.
    pub name: Spanned<String>,
    /// Its addresses, `192.168.10.0/24`; absent where somebody else hands
    /// an address on it.
    #[serde(default)]
    pub range: Option<Spanned<String>>,
    /// What the internet is to it, for every machine on it (Q-330).
    #[serde(default)]
    pub internet: Option<Spanned<Internet>>,
    /// The old spelling of `internet`, read as it while the file is read.
    #[serde(default)]
    pub public: Option<Spanned<bool>>,
    /// Its VLAN id.
    #[serde(default)]
    pub vlan: Option<Spanned<u16>>,
    /// Its names below the domain.
    #[serde(default)]
    pub subdomain: Option<Spanned<String>>,
    /// Whether its clients reach each other.
    #[serde(default)]
    pub clients: Option<Spanned<Clients>>,
    /// The run of addresses its provider hands out.
    #[serde(default)]
    pub dhcp: Option<Spanned<String>>,
    /// A wireless network machines join.
    #[serde(default)]
    pub wifi: Option<Wifi>,
    /// The former spelling of `wifi` (Q-337), read as it.
    #[serde(default)]
    pub wlan: Option<Wifi>,
    /// The devices that reach it through a tunnel, whose end is its
    /// provider; said at the tunnel's first line, the one below
    /// `wireguard:`.
    #[serde(default)]
    pub wireguard: Option<Spanned<Tunnelled>>,
}

impl ProjectNetwork {
    /// The subdomain its own names are under: the one it declares, or, where
    /// its provider hands addresses out and it declares none, its name -- as
    /// [`crate::schema::networks::Network::own_subdomain`] says of a machine's
    /// network (decision 0076).
    #[must_use]
    pub fn own_subdomain(&self) -> Option<&Spanned<String>> {
        self.subdomain
            .as_ref()
            .or_else(|| self.dhcp.as_ref().map(|_| &self.name))
    }

    /// The field [`ProjectNetwork::own_subdomain`] is written in.
    #[must_use]
    pub fn own_subdomain_field(&self) -> &'static str {
        if self.subdomain.is_some() {
            "networks.subdomain"
        } else {
            "networks.name"
        }
    }
}

/// A network devices reach through a tunnel: the port its provider answers
/// on, and who may join (round 15, projects' `WireGuard`).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tunnelled {
    /// The UDP port the provider answers on from the exposed network;
    /// `WireGuard`'s own unless written.
    #[serde(default)]
    pub port: Option<Spanned<u16>>,
    /// The devices that may join.
    pub peers: Spanned<Vec<crate::schema::wireguard::Peer>>,
}

/// How many machines an entry is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Instances {
    /// One machine, with an identity in the project.
    One,
    /// A class: any number, told apart by the installer.
    Many,
}

/// A machine of the project.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    /// Its name: the host name of a single machine, a class's name.
    pub name: Spanned<String>,
    /// Its file, `<name>.atomos.yaml` unless written.
    #[serde(default)]
    pub file: Option<Spanned<String>>,
    /// Its site; derived where the project has one.
    #[serde(default)]
    pub site: Option<Spanned<String>>,
    /// One or many -- no default (round 15, 1.5).
    pub instances: Spanned<Instances>,
}

impl Entry {
    /// The file it is described in, relative to the project's directory.
    #[must_use]
    pub fn file(&self) -> String {
        self.file.as_ref().map_or_else(
            || format!("{}.atomos.yaml", self.name.value),
            |file| file.value.clone(),
        )
    }
}

/// A machine's attachment to a network of the project: what is the
/// machine's own on it.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Attachment {
    /// The project's network.
    #[serde(default = "crate::schema::former::unwritten")]
    pub network: Spanned<String>,
    /// The former spelling of `network` (Q-331): read as it while the file
    /// is read, and empty after.
    #[serde(default)]
    pub name: Option<Spanned<String>>,
    /// Whether this machine runs it.
    pub role: Spanned<Role>,
    /// Its address on it; a provider's is the range's first host unless
    /// written.
    #[serde(default)]
    pub address: Option<Spanned<String>>,
    /// The session's login, with `address: pppoe`.
    #[serde(default)]
    pub pppoe: Option<Pppoe>,
    /// Its socket, where every machine of the entry has the same.
    #[serde(default)]
    pub port: Option<Spanned<String>>,
    /// Whether the network arrives tagged on that socket.
    #[serde(default)]
    pub tagged: Option<Spanned<bool>>,
    /// That this network is the machine's way out, where it is on several a
    /// provider routes to a way out (Q-272).
    #[serde(default)]
    pub way_out: Option<Spanned<bool>>,
    /// The router, beside a fixed address on a network the internet is behind
    /// (Q-275).
    #[serde(default)]
    pub gateway: Option<Spanned<String>>,
    /// Its place among the machine's ways out, where it has several
    /// (Q-272, multi-WAN).
    #[serde(default)]
    pub priority: Option<Spanned<u8>>,
}

impl crate::schema::former::Spelled for Attachment {
    fn read_former_spellings(
        &mut self,
        path: &str,
        translated: &mut Vec<crate::schema::former::Translated>,
    ) -> Result<(), Error> {
        crate::schema::former::read_as_successor(
            path,
            ("networks.name", self.name.take()),
            ("networks.network", &mut self.network),
            String::clone,
            translated,
        )?;
        crate::schema::former::required(
            path,
            "networks.network",
            &self.network,
            (at(&self.role), "the project's network the machine is on"),
        )
    }
}

/// A refusal of one field of the project file.
fn refused(
    path: &str,
    location: Location,
    field: &str,
    (problem, expected): (&str, &str),
    found: String,
    remedy: &str,
) -> Error {
    crate::error::Invalid {
        path: path.to_owned(),
        location,
        field: field.to_owned(),
        problem: problem.to_owned(),
        expected: expected.to_owned(),
        found,
        remedy: remedy.to_owned(),
    }
    .at()
}

/// Read a project file and check it on its own terms: its names, its sites,
/// its networks and its machines.
///
/// # Errors
///
/// [`Error`] naming the file, the line and the column.
pub fn read(path: &str, source: &str) -> Result<Project, Error> {
    let mut project: Project = serde_saphyr::from_str(source).map_err(|error| {
        let location = error.location().map(|at| Location {
            line: at.line(),
            column: at.column(),
        });
        Error::Parse {
            path: path.to_owned(),
            location,
            message: crate::parser_said(&error),
        }
    })?;
    project.read_former_spellings(path)?;
    project.check(path)?;
    crate::nothing_written(path, source)?;
    Ok(project)
}

impl Project {
    /// Every former spelling the project file writes read as its successor
    /// (Q-331): a network's `public`, a test's `from` naming one of its
    /// machines, which `machine` says, and what a test's own fields were
    /// written as -- a `dhcp` by a network's range; a network's `wlan`.
    fn read_former_spellings(&mut self, path: &str) -> Result<(), Error> {
        use crate::schema::former::Spelled as _;
        for network in &mut self.networks {
            crate::schema::networks::read_public(
                path,
                &mut network.public,
                &mut network.internet,
                &mut self.translated,
            )?;
            crate::schema::networks::read_wlan(
                path,
                &mut network.wlan,
                &mut network.wifi,
                &mut self.translated,
            )?;
        }
        for test in &mut self.tests {
            test.read_former_spellings(path, &mut self.translated)?;
            let a_machine = test.from.take_if(|from| {
                self.machines
                    .iter()
                    .any(|entry| entry.name.value == from.value)
            });
            crate::schema::former::read_as_successor(
                path,
                ("tests.from", a_machine),
                ("tests.machine", &mut test.machine),
                String::clone,
                &mut self.translated,
            )?;
        }
        Ok(())
    }

    /// Its fields on their own terms.
    fn check(&self, path: &str) -> Result<(), Error> {
        units::named(path, "name", &self.name, NAME, "names the project")?;
        if let Some(description) = &self.description {
            crate::schema::validate_description(path, description)?;
        }
        if let Some(domain) = &self.domain {
            crate::schema::validate_domain(path, domain)?;
        }
        self.check_sites(path)?;
        self.check_networks(path)?;
        self.check_machines(path)?;
        self.names_apart(path)?;
        self.check_links(path)?;
        crate::schema::backup::validate_targets(path, &self.backups)?;
        crate::schema::administrators::validate(
            path,
            &self.administrators,
            self.recovery.as_ref(),
        )?;
        if let Some(recovery) = &self.recovery {
            crate::schema::recovery::validate(path, recovery, &self.administrators)?;
        }
        crate::coherence::acknowledge::validate(path, &self.acknowledge)?;
        if let Some(update) = &self.update {
            crate::schema::update::validate(path, update, &self.administrators)?;
        }
        self.check_tests(path)
    }

    /// A machine and a network of one name: a test's `from` named either,
    /// and a name is one thing's (Q-331).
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
                location: at(&machine.name),
                field: "machines.name".to_owned(),
                note: format!("the machine {:?}", machine.name.value),
            },
            related: vec![crate::error::Anchor {
                location: at(&network.name),
                field: "networks.name".to_owned(),
                note: format!("the network {:?}", network.name.value),
            }],
            remedy: "rename one of them: a name is one thing's, wherever it is referred to"
                .to_owned(),
        }
        .at())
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
                .map(|entry| entry.name.value.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        };
        for test in &self.tests {
            if let Some(asking) = &test.machine
                && self.asked_from_a_machine(test).is_none()
            {
                return Err(refused(
                    path,
                    at(asking),
                    "tests.machine",
                    ("a machine the project does not have", "one of its machines"),
                    format!("{:?}; its machines are {}", asking.value, machines()),
                    "name the machine of the project's `machines` that asks the test",
                ));
            }
            let asked_from_a_machine = self.asked_from_a_machine(test).is_some();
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

    /// The machine that asks a test, where its `machine` names one.
    fn asked_from_a_machine(&self, test: &crate::schema::operator_tests::Test) -> Option<&Entry> {
        let asking = test.machine.as_ref()?;
        self.machines
            .iter()
            .find(|entry| entry.name.value == asking.value)
    }

    fn check_sites(&self, path: &str) -> Result<(), Error> {
        if self.sites.is_empty() {
            return Err(refused(
                path,
                Location { line: 1, column: 1 },
                "sites",
                (
                    "a project at no place",
                    "a site at least: its name and its timezone",
                ),
                "no site".to_owned(),
                "every machine is somewhere, and its clock is its site's",
            ));
        }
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
            let site_s = |error: Error| match error {
                Error::Invalid(mut invalid) => {
                    if let Some(rest) = invalid.field.strip_prefix("system.") {
                        invalid.field = format!("sites.{rest}");
                    }
                    Error::Invalid(invalid)
                }
                other => other,
            };
            crate::schema::system::validate_timezone(path, &site.timezone).map_err(site_s)?;
            if let Some(country) = &site.country {
                crate::schema::system::validate_country(path, country).map_err(site_s)?;
            }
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
    /// once they are read ([`assemble_every`]).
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
                && let (Some((octets, prefix)), Some((first, last))) = (
                    crate::schema::networks::parse_cidr(&range.value),
                    crate::schema::networks::parse_range(&dhcp.value),
                )
            {
                let mask = crate::schema::networks::mask(prefix);
                let base = u32::from_be_bytes(octets);
                let inside = |address: u32| address & mask == base;
                if !inside(first) || !inside(last) || first == base || last == base | !mask {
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
        let names: Vec<Spanned<String>> = self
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
            };
            units::named(path, "machines.name", &machine.name, longest, becomes)?;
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
            self.site_of(path, machine)?;
        }
        Ok(())
    }

    /// The site a machine is at: its entry's, or the project's one.
    ///
    /// # Errors
    ///
    /// A site no site of the project's is, or none where there are several.
    pub fn site_of(&self, path: &str, machine: &Entry) -> Result<&Site, Error> {
        let known = || {
            self.sites
                .iter()
                .map(|site| site.name.value.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        };
        match (&machine.site, &self.sites[..]) {
            (Some(named), sites) => sites
                .iter()
                .find(|site| site.name.value == named.value)
                .ok_or_else(|| {
                    refused(
                        path,
                        at(named),
                        "machines.site",
                        (
                            "a site the project does not have",
                            "one of the project's sites",
                        ),
                        format!("{:?}; the sites are {}", named.value, known()),
                        "declare the site under `sites`, or name one that is there",
                    )
                }),
            (None, [one]) => Ok(one),
            (None, _) => Err(refused(
                path,
                at(&machine.name),
                "machines.site",
                (
                    "a machine at no site, in a project of several",
                    "the site it is at",
                ),
                format!("no site; the sites are {}", known()),
                "where a project has one site every machine is at it; with several, each says \
                 which",
            )),
        }
    }

    /// The project's network of that name.
    #[must_use]
    pub fn network(&self, name: &str) -> Option<&ProjectNetwork> {
        self.networks
            .iter()
            .find(|network| network.name.value == name)
    }
}

/// Read a machine's file: everything a configuration has but its name, which
/// is its entry's, and the project's blocks, which it is on rather than
/// declares.
///
/// The name is given to the reader at the end of the text, where it moves no
/// line, so that what is read is the configuration everything after the
/// check knows -- with each network an [`Attachment`].
///
/// # Errors
///
/// [`Error`] naming the file, the line and the column -- for a name, a
/// domain, a tunnel or a clock written here, the project's to say.
pub fn machine(path: &str, source: &str, entry: &Entry) -> Result<Config<Attachment>, Error> {
    if let Some(line) = source
        .lines()
        .position(|line| line.starts_with("name:") || line.starts_with("domain:"))
    {
        let key = source
            .lines()
            .nth(line)
            .and_then(|line| line.split(':').next());
        return Err(refused(
            path,
            Location {
                line: u64::try_from(line + 1).unwrap_or(u64::MAX),
                column: 1,
            },
            key.unwrap_or("name"),
            (
                "the project's to say, in a machine's file",
                "the machine's own blocks alone",
            ),
            format!("{} written here", key.unwrap_or("name")),
            "a machine's name is its entry's in the project, and the domain the project's: \
             one thing said in one place",
        ));
    }
    let named = format!(
        "{}\nname: {}\n",
        source.trim_end_matches('\n'),
        entry.name.value
    );
    let machine: Config<Attachment> = serde_saphyr::from_str(&named).map_err(|error| {
        let location = error.location().map(|at| Location {
            line: at.line(),
            column: at.column(),
        });
        Error::Parse {
            path: path.to_owned(),
            location,
            message: crate::parser_said(&error),
        }
    })?;
    if let Some(access) = machine.wireguard.first() {
        return Err(refused(
            path,
            at(&access.network),
            "wireguard",
            (
                "a tunnel declared by a machine",
                "the tunnel on the project's network, with its peers",
            ),
            format!("an access to {:?}", access.network.value),
            "a network devices reach through a tunnel says so in the project, where the \
             network is declared",
        ));
    }
    let mut machine = machine;
    machine.read_former_spellings(path)?;
    machine.written_empty = crate::nothing_written(path, source).err().map(Box::new);
    if let Some((field, written)) = machine.system.as_ref().and_then(|system| {
        [
            ("system.hostname", system.hostname.as_ref()),
            ("system.timezone", system.timezone.as_ref()),
            ("system.country", system.country.as_ref()),
        ]
        .into_iter()
        .find_map(|(field, value)| Some((field, value?)))
    }) {
        return Err(refused(
            path,
            at(written),
            field,
            (
                "the project's to say, in a machine's file",
                "the machine's own fields alone",
            ),
            format!("{:?}", written.value),
            "a machine's host name is its name in the project, and its clock and country its \
             site's",
        ));
    }
    Ok(machine)
}

/// Assemble one machine of the project: its entry, its file, and what of the
/// project it is on, into the configuration everything after the check
/// reads -- and check that whole.
///
/// Alone, it derives no address from the machine's name: which hosts are
/// free is the whole project's to say, and [`assemble_every`] says it.
///
/// # Errors
///
/// [`Error`] at the line of whichever file says what is wrong.
pub fn assemble(
    project: &Project,
    project_path: &str,
    entry: &Entry,
    machine: Config<Attachment>,
    path: &str,
) -> Result<Config, Error> {
    assemble_one(project, project_path, entry, machine, path, Vec::new())
}

/// Every network a machine is on, as it is on it -- `named`, the addresses
/// derived from its name, put at their attachments -- and where each
/// address no machine wrote is said: the project's, its network's range's
/// or the machine's name's.
fn networks(
    project: &Project,
    path: &str,
    attachments: Vec<Attachment>,
    many: bool,
    mut named: Vec<network_plan::FromAName>,
) -> Result<(Vec<Network>, Vec<FromTheProject>), Error> {
    let mut networks = Vec::with_capacity(attachments.len());
    let mut derived = Vec::new();
    for (index, attachment) in attachments.into_iter().enumerate() {
        let from_its_name = named
            .iter()
            .position(|named| named.attachment == index)
            .map(|at| named.swap_remove(at));
        let written = attachment.address.is_some();
        let network = network(project, path, attachment, many, from_its_name)?;
        if !written {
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

/// One machine assembled, with the addresses derived from its name on the
/// project's networks it is on ([`network_plan::addresses_from_names`]).
fn assemble_one(
    project: &Project,
    project_path: &str,
    entry: &Entry,
    machine: Config<Attachment>,
    path: &str,
    named: Vec<network_plan::FromAName>,
) -> Result<Config, Error> {
    let site = project.site_of(project_path, entry)?;
    let many = entry.instances.value == Instances::Many;
    let (networks, derived) = networks(project, path, machine.networks, many, named)?;
    // A tunnel's end is its network's provider.
    let wireguard: Vec<crate::schema::wireguard::WireGuard> = networks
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
        .collect();
    let mut system = machine.system.unwrap_or_default();
    system.timezone = Some(site.timezone.clone());
    system.country.clone_from(&site.country);
    let config = Config {
        name: entry.name.clone(),
        domain: project.domain.clone(),
        description: machine.description,
        variables: machine.variables,
        system: Some(system),
        packages: machine.packages,
        files: machine.files,
        users: machine.users,
        networks,
        bonds: machine.bonds,
        drivers: machine.drivers,
        dns: machine.dns,
        firewall: machine.firewall,
        tests: with_the_project_s(machine.tests, project, entry),
        kiosk: machine.kiosk,
        ssh: machine.ssh,
        wireguard,
        dyndns: machine.dyndns,
        backup: machine.backup.map(|backup| backed_up(project, backup)),
        postgres: machine.postgres,
        services: machine.services,
        vault: machine.vault,
        storage: machine.storage,
        mounts: machine.mounts,
        journal: machine.journal,
        time: machine.time,
        target: machine.target,
        vm: machine.vm,
        acknowledge: machine.acknowledge,
        project_acknowledge: project.acknowledge.clone(),
        outputs: machine.outputs,
        machine: machine.machine,
        from_the_project: Vec::new(),
        written_empty: None,
        translated: project
            .translated
            .iter()
            .cloned()
            .chain(machine.translated)
            .collect(),
        trust: None,
        asks: asked_by(project, entry).cloned().collect(),
        links: links::of(project, entry),
        published: project
            .update
            .as_ref()
            .map(|update| published(project, project_path, update)),
    };
    if many {
        nothing_of_one_in_a_class(path, &config)?;
    }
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
    let mut config = config;
    if many {
        owned.push(named_as_a_class(&mut config, entry));
    }
    config.from_the_project = owned;
    Ok(config)
}

/// What a machine of `project`, read from `project_path`, is told of its
/// updates: the project, its update address, and the administrators it
/// admits.
fn published(
    project: &Project,
    project_path: &str,
    update: &crate::schema::update::Update,
) -> crate::schema::update::Published {
    crate::schema::update::Published {
        project: project.name.value.clone(),
        from: crate::schema::update::directory(&update.from.value),
        at: at(&update.from),
        administrators: crate::schema::administrators::admitted(
            project_path,
            &project.administrators,
        ),
    }
}

/// A machine's backup, with the target its `to` names in the project, if one
/// does: a name nothing declares, or an address written where the name
/// belongs, is refused by the backup's own check.
fn backed_up(
    project: &Project,
    mut backup: crate::schema::backup::Backup,
) -> crate::schema::backup::Backup {
    backup.target = project
        .backups
        .iter()
        .find(|target| target.name.value == backup.to.value)
        .cloned();
    backup
}

/// What of a machine's the project file says beyond its fields: a link's
/// key, said of the link's line there, and a test of the project's, said of
/// its lines there, whatever of it is refused or claimed.
fn written_there(project: &Project, entry: &Entry, config: &Config) -> Vec<FromTheProject> {
    config
        .links
        .iter()
        .map(|link| FromTheProject {
            at: link.entered,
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
    let system = config.system.get_or_insert_with(Default::default);
    system.hostname = Some(Spanned::new(
        format!("{}{DEVICE}", entry.name.value),
        entry.instances.referenced,
        entry.instances.defined,
    ));
    FromTheProject {
        at: at(&entry.instances),
        field: "system.hostname",
        written: "machines.instances",
    }
}

/// A machine's tests, `own`, and the project's of it, each as its own -- its
/// `on` said.
fn with_the_project_s(
    own: Vec<crate::schema::operator_tests::Test>,
    project: &Project,
    entry: &Entry,
) -> Vec<crate::schema::operator_tests::Test> {
    own.into_iter()
        .chain(
            of_the_project(project, entry).map(|test| crate::schema::operator_tests::Test {
                on: None,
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
/// `system.timezone` and the project's `sites.timezone`.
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
        .filter_map(|network| Some((network.port.as_ref()?, "networks.port")))
        .chain(
            config
                .bonds
                .iter()
                .flat_map(|bond| bond.ports.iter().map(|port| (port, "bonds.ports"))),
        )
        .find(|(port, _)| crate::schema::bonds::is_hardware_address(&port.value));
    if let Some((port, field)) = card {
        return Err(refused(
            path,
            at(port),
            field,
            (
                "a card's hardware address on a class",
                "a slot, as udev names it (`pci-0000:00:10.0`), or a bond's name",
            ),
            format!("{:?}", port.value),
            "a hardware address is one device's card: every other device of the class has \
             another",
        ));
    }
    if crate::schema::postgres::served_names(config).is_some()
        && let Some(client) = config
            .postgres
            .as_ref()
            .and_then(|postgres| postgres.value.clients.first())
    {
        return Err(refused(
            path,
            at(&client.name),
            "postgres.clients.name",
            (
                "a database of the internal CA on a class",
                "a single machine that serves it",
            ),
            format!("{:?}", client.name.value),
            "issuing its certificate needs the CA's key in the machine's vault, and the CA's key \
             is on the one machine that issues -- not on every device of a class",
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

/// Where the assembled configuration's values from the project file were
/// written there, and the field each is: what a refusal of them is said of.
fn from_the_project(config: &Config) -> Vec<FromTheProject> {
    let mut owned = Vec::new();
    let mut take = |at: Location, field: &'static str, written: &'static str| {
        owned.push(FromTheProject { at, field, written });
    };
    take(at(&config.name), "name", "machines.name");
    if let Some(published) = &config.published {
        take(published.at, "update.from", "update.from");
    }
    if let Some(domain) = &config.domain {
        take(at(domain), "domain", "domain");
    }
    if let Some(system) = &config.system {
        if let Some(zone) = &system.timezone {
            take(at(zone), "system.timezone", "sites.timezone");
        }
        if let Some(country) = &system.country {
            take(at(country), "system.country", "sites.country");
        }
    }
    for network in &config.networks {
        if let Some(vlan) = &network.vlan {
            take(at(vlan), "networks.vlan", "networks.vlan");
        }
        if let Some(internet) = network
            .internet
            .as_ref()
            .filter(|_| network.way_out.is_none())
        {
            take(at(internet), "networks.internet", "networks.internet");
        }
        if let Some(range) = &network.range {
            take(at(range), "networks.range", "networks.range");
        }
        if let Some(subdomain) = &network.subdomain {
            take(at(subdomain), "networks.subdomain", "networks.subdomain");
        }
        if let Some(dhcp) = &network.dhcp {
            take(at(&dhcp.range), "networks.dhcp.range", "networks.dhcp");
        }
        if let Some(clients) = &network.clients {
            take(at(clients), "networks.clients", "networks.clients");
        }
        if let Some(wifi) = &network.wifi {
            take(at(&wifi.ssid), "networks.wifi.ssid", "networks.wifi.ssid");
            take(
                at(&wifi.passphrase),
                "networks.wifi.passphrase",
                "networks.wifi.passphrase",
            );
        }
    }
    // The target a backup names is the project's.
    if let Some(target) = config
        .backup
        .as_ref()
        .and_then(|backup| backup.target.as_ref())
    {
        take(at(&target.to), "backup.target", "backups.to");
    }
    // A tunnel is its network's, every line of it.
    for access in &config.wireguard {
        // The network it is on is the network's own line.
        take(at(&access.network), "wireguard.network", "networks.name");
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
    owned
}

/// A refusal of the assembled configuration, said of the file each of its
/// lines is in: a value the project gave is the project file's line, and
/// its field the one written there -- `sites.timezone`, not the machine's
/// `system.timezone`.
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
                    anchor.field = format!("{other}: {}", anchor.field);
                }
            }
            Error::Contradiction(contradiction)
        }
        parse @ Error::Parse { .. } => parse,
    }
}

/// One network as the machine is on it: the project's network, and the
/// machine's attachment to it -- at the address its name leads to, where
/// the project derives one.
fn network(
    project: &Project,
    path: &str,
    attachment: Attachment,
    many: bool,
    from_its_name: Option<network_plan::FromAName>,
) -> Result<Network, Error> {
    let Some(declared) = project.network(&attachment.network.value) else {
        let known: Vec<&str> = project
            .networks
            .iter()
            .map(|network| network.name.value.as_str())
            .collect();
        return Err(refused(
            path,
            at(&attachment.network),
            "networks.network",
            (
                "a network the project does not declare",
                "one of the project's networks",
            ),
            format!(
                "{:?}; the project's are {}",
                attachment.network.value,
                known.join(", ")
            ),
            "declare the network once, in the project, and say here that the machine is on it",
        ));
    };
    if many && attachment.role.value == Role::Provider {
        return Err(refused(
            path,
            at(&attachment.role),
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
    a_way_out_where_one_can_be(declared, path, &attachment)?;
    let (address, from_the_name) = match from_its_name {
        Some(named) => (named.address, Some(named.told)),
        None => (address(declared, path, &attachment, many)?, None),
    };
    // What its provider does on it -- its names, its addresses handed out,
    // its clients kept apart -- is the provider's alone; every machine on it
    // is on its VLAN, and joins its radio.
    let runs = attachment.role.value == Role::Provider;
    let handed = address.value == "dhcp";
    Ok(Network {
        name: attachment.network,
        role: attachment.role,
        address,
        vlan: declared.vlan.clone(),
        subdomain: declared.subdomain.clone().filter(|_| runs),
        dhcp: declared
            .dhcp
            .clone()
            .filter(|_| runs)
            .map(|range| Dhcp { range }),
        wifi: declared.wifi.clone(),
        wlan: None,
        pppoe: attachment.pppoe,
        gateway: attachment.gateway,
        priority: attachment.priority,
        port: attachment.port,
        tagged: attachment.tagged,
        clients: declared.clients.clone().filter(|_| runs),
        neighbours: Vec::new(),
        named_by: None,
        from_the_name,
        way_out: attachment
            .way_out
            .as_ref()
            .filter(|way_out| way_out.value)
            .map(at),
        internet: match attachment.way_out.filter(|way_out| way_out.value) {
            // Its way out, as the machine says: a network the internet is
            // behind, and does not reach in -- a router of the project's
            // translates the addresses -- said at its own line.
            Some(way_out) => Some(Spanned::new(
                Internet::Outbound,
                way_out.referenced,
                way_out.defined,
            )),
            None => declared.internet.clone(),
        },
        public: None,
        // Its addresses, where somebody else's DHCP server hands this
        // machine one of them: what an inward service is accepted from.
        range: declared.range.clone().filter(|_| !runs && handed),
    })
}

/// A machine's `way_out` (Q-272), where it says one: on a network of
/// somebody else's that the internet is not behind already (Q-330).
fn a_way_out_where_one_can_be(
    declared: &ProjectNetwork,
    path: &str,
    attachment: &Attachment,
) -> Result<(), Error> {
    let Some(way_out) = attachment.way_out.as_ref().filter(|way_out| way_out.value) else {
        return Ok(());
    };
    let why = match declared.internet.as_ref().map(|internet| internet.value) {
        _ if attachment.role.value == Role::Provider => {
            "this machine provides it: its way out is somebody else's network"
        }
        Some(Internet::Exposed) => {
            "the internet reaches into the network already, and a machine on it goes out there"
        }
        Some(Internet::Outbound) => {
            "the internet is behind the network already, and a machine on it goes out there"
        }
        Some(Internet::None) | None => return Ok(()),
    };
    Err(refused(
        path,
        at(way_out),
        "networks.way_out",
        (
            "a way out on a network that cannot be one",
            "way_out on a network of somebody else's whose `internet` is none",
        ),
        format!("way_out on {:?}", attachment.network.value),
        why,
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
    (octets, length): ([u8; 4], u8),
) -> Result<(), Error> {
    let Ok(address) = written.value.parse::<std::net::Ipv4Addr>() else {
        return Ok(());
    };
    let mask = crate::schema::networks::mask(length);
    let network = u32::from_be_bytes(octets) & mask;
    let host = u32::from(address);
    let broadcast = network | !mask;
    // A /31 has two hosts and neither address is the network's; a /32 one.
    let edges = length < 31 && (host == network || host == broadcast);
    if host & mask == network && !edges {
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
fn address(
    declared: &ProjectNetwork,
    path: &str,
    attachment: &Attachment,
    many: bool,
) -> Result<Spanned<String>, Error> {
    let prefix = declared
        .range
        .as_ref()
        .and_then(|range| crate::schema::networks::parse_cidr(&range.value));
    match (&attachment.address, prefix) {
        (Some(written), _) if many && written.value != "dhcp" => Err(refused(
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
        (Some(written), Some(_)) if written.value.contains('/') => Err(refused(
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
        (Some(written), Some((octets, length)))
            if written.value != "dhcp" && written.value != "pppoe" =>
        {
            a_host_of(declared, path, written, (octets, length))?;
            Ok(Spanned::new(
                format!("{}/{length}", written.value),
                written.referenced,
                written.defined,
            ))
        }
        (Some(written), _) => Ok(written.clone()),
        (None, Some((octets, length))) if attachment.role.value == Role::Provider => {
            let range = declared.range.as_ref().unwrap_or(&declared.name);
            let first = std::net::Ipv4Addr::from(u32::from_be_bytes(octets).wrapping_add(1));
            Ok(Spanned::new(
                format!("{first}/{length}"),
                range.referenced,
                range.defined,
            ))
        }
        (None, _) if many => Ok(Spanned::new(
            "dhcp".to_owned(),
            attachment.network.referenced,
            attachment.network.defined,
        )),
        (None, _) => Err(refused(
            path,
            at(&attachment.network),
            "networks.address",
            (
                "a machine on a network with no address on it",
                "dhcp, pppoe or an address -- a provider's is its range's first host, and a \
                 single machine's is derived from its name only on a network with a range that \
                 a machine of the project provides",
            ),
            format!("no address on {:?}", attachment.network.value),
            "nothing derives one here: write how the machine gets its address on this network",
        )),
    }
}

/// Every machine of a project, assembled, and each that runs a network told
/// of the others on it ([`Neighbour`]): what `atomos` reads a project as.
/// `read` is each machine's entry, its file's path as it is said, and the
/// file read ([`machine`]).
///
/// # Errors
///
/// Two machines that provide one network, a tunnel on a network no machine
/// provides, a machine that does not assemble,
/// a fixed address two hosts hold or one in the run its provider hands out,
/// a network with no host left for an address derived from a name, one VLAN
/// id on two networks of one site, a subdomain that hides a name of the
/// project's, or a name a network would answer for two things.
pub fn assemble_every<'p>(
    project: &'p Project,
    project_path: &str,
    read: Vec<(&'p Entry, String, Config<Attachment>)>,
) -> Result<Vec<(&'p Entry, String, Config)>, Error> {
    let all: Vec<(&str, &Config<Attachment>)> = read
        .iter()
        .map(|(_, path, machine)| (path.as_str(), machine))
        .collect();
    one_provider_each(&all)?;
    network_plan::tunnels_ended(project, project_path, &all)?;
    // Before any is assembled, as which hosts are free is every machine's
    // to say; checked with the rest after.
    let named = network_plan::addresses_from_names(project, project_path, &read)?;
    let mut assembled = read
        .into_iter()
        .zip(named)
        .map(|((entry, path, machine), named)| {
            assemble_one(project, project_path, entry, machine, &path, named)
                .map(|config| (entry, path, config))
        })
        .collect::<Result<Vec<_>, _>>()?;
    network_plan::addresses_held_once(project, project_path, &assembled)?;
    network_plan::vlans_apart_on_each_site(project, project_path, &assembled)?;
    network_plan::subdomains_hide_no_name(project, project_path, &assembled)?;
    introduce::introduce(&mut assembled)?;
    links::linked(project, project_path, &mut assembled)?;
    for (_, path, config) in &assembled {
        crate::coherence::told_a_resolver(path, config)?;
    }
    Ok(assembled)
}

/// One provider of each network: two machines that both run one -- both
/// hand out its addresses, both answer for its names -- are a riddle in
/// operation, and refused here, naming both.
///
/// # Errors
///
/// [`Error::Contradiction`] naming both machines' lines.
pub fn one_provider_each(machines: &[(&str, &Config<Attachment>)]) -> Result<(), Error> {
    let mut providers: BTreeMap<&str, (&str, &Attachment)> = BTreeMap::new();
    for (path, machine) in machines {
        let name = machine.name.value.as_str();
        for attachment in &machine.networks {
            if attachment.role.value != Role::Provider {
                continue;
            }
            if let Some((first, earlier)) =
                providers.insert(&attachment.network.value, (name, attachment))
            {
                return Err(crate::error::Contradiction {
                    path: (*path).to_owned(),
                    problem: format!(
                        "two machines provide {:?}: {name} and {first}",
                        attachment.network.value
                    ),
                    primary: crate::error::Anchor {
                        location: at(&attachment.role),
                        field: "networks.role".to_owned(),
                        note: format!("{name} provides it"),
                    },
                    related: vec![crate::error::Anchor {
                        location: at(&earlier.role),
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
