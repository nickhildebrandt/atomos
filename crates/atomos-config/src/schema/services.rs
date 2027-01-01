// SPDX-License-Identifier: Apache-2.0

//! A program run as a native service of the operator's own (M3.22, Q-314):
//! a general building block, not a module per kind of application.
//!
//! ```yaml
//! services:
//!   - name: releases
//!     package: nginx                # optional: the Debian package that brings the program
//!     command: [/usr/sbin/nginx, -e, stderr, -c, /etc/releases/nginx.conf, -g, "daemon off;"]
//!     speaks: [http]
//!     reachable_from: [home]
//!     reads: [/srv/work/releases]
//! ```
//!
//! A service says what it speaks, never which port (Q-336): an application
//! protocol of atomos's catalogue ([`crate::protocols`]), whose standard
//! gives its ports and whose judgement says whether the internet has any
//! business reaching it. A port is written only where the software listens
//! elsewhere, `postgresql/15432`; software the catalogue does not describe
//! is written by its transport and port, `tcp/7777`.
//!
//! A service the internet reaches may be narrowed to the countries its
//! senders are in, `countries: [DE, AT, CH]` (decision 0092): an additional
//! factor against the internet's noise, never the protection itself -- a
//! sender abroad behind a VPN at home is let through, and a sender at home
//! whom DB-IP places abroad is not.
//!
//! What a service *is* is said here: its program, where the program comes
//! from, the protocols it answers in and the networks that reach them, and what it
//! reads beyond the system's own files. How it is confined is not: the unit is
//! written by the unit module, under the baseline every unit of atomos's
//! carries, and nothing here can loosen it (§12, §5b). Its own configuration
//! file comes through `files`, as every file the operator ships does.

use atomos_brake::kept::NAME;
use atomos_yaml::Spanned;
use serde::Deserialize;

use super::devices::Device;
use super::firewall::Port;
use super::observation::Metrics;
use super::removed::{Removed, ServicePorts};
use super::units::{ACCOUNT_NAME, Program, Size, named};
use super::{Config, at, once, validate_absolute_path};
use crate::error::Error;
use crate::protocols::Spoken;
use crate::schema::registry::{Absence, Block, Described, Field, Kind};

/// The first port nobody but root binds: a service that answers on one below
/// it is granted the one capability that binds it, and nothing else.
pub const PRIVILEGED: u16 = 1024;

/// What every unit atomos writes for itself begins with: no service the
/// operator names may, so that its unit and its directories are never one of
/// atomos's own.
pub const ATOMOS_OWN: &str = "atomos-";

/// The names a service may not have, as its `AppArmor` profile is laid
/// under `/etc/apparmor.d` by its name (roadmap M4.9): each directory the
/// parser reads there beside the profiles -- the ABI every profile names,
/// the abstractions, the tunables, the local additions, the profiles
/// disabled or in complain mode, the cache -- which a file of that name
/// would take, so that no profile's `abi <abi/4.0>` resolved and the
/// machine's whole policy failed to compile; and `unconfined`, the kernel's
/// own name for what no profile confines.
pub const APPARMOR_RESERVED: &[&str] = &[
    "abi",
    "abstractions",
    "cache",
    "disable",
    "force-complain",
    "local",
    "tunables",
    "unconfined",
];

/// The trees every service reads already, read-only, and those that are no
/// place of the machine's at all: a path the field names there does nothing,
/// or nothing that lasts. Each with why, for the refusal.
const NOT_READ: &[(&str, &str)] = &[
    (
        "/etc",
        "the system's configuration, which every service reads already, read-only: naming it \
         does nothing",
    ),
    (
        "/usr",
        "the system's programs and data, which every service reads already, read-only: naming \
         it does nothing",
    ),
    (
        "/boot",
        "what the machine boots from, which no service of the operator's reads",
    ),
    (
        "/home",
        "a person's home, which every service is kept out of (ProtectHome)",
    ),
    (
        "/root",
        "root's home, which every service is kept out of (ProtectHome)",
    ),
    (
        "/proc",
        "the kernel's view of the processes, made anew at every boot",
    ),
    (
        "/sys",
        "the kernel's view of the devices, made anew at every boot",
    ),
    (
        "/dev",
        "the devices, which are a grant of their own and not a path to read",
    ),
    (
        "/run",
        "what lasts until the machine stops, made anew at every boot; a service's own is its \
         runtime directory, /run/<name>",
    ),
    (
        "/tmp",
        "a temporary directory, of which every service has one of its own (PrivateTmp)",
    ),
    (
        "/var/tmp",
        "a temporary directory, of which every service has one of its own (PrivateTmp)",
    ),
];

/// The programs that run PostgreSQL's server, or start it: the server
/// itself, its former name, and the controllers of Debian's and of
/// PostgreSQL's own that start it in the background.
const POSTGRESQL_SERVERS: &[&str] = &[
    "postgres",
    "postmaster",
    "pg_ctl",
    "pg_ctlcluster",
    "pg_createcluster",
];

/// Why a machine runs no PostgreSQL server of its own: the decision, and
/// what follows it.
const POSTGRESQL_REFUSED: &str = "PostgreSQL runs only through CloudNativePG in k3s, even \
     on one machine (Q-362, the owner's decision of 2026-12-16), which is not built yet \
     (roadmap M5.9); one way for one function, and no service runs a PostgreSQL server of its \
     own. A PostgreSQL package that nothing starts -- its programs, its libraries -- stays a \
     package as any is";

/// One service.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Service {
    /// What the operator calls it: its unit is `<name>.service`, and its
    /// directories `/run/<name>` and `/var/lib/<name>`.
    pub name: Spanned<String>,

    /// The Debian package that brings the program, installed as packages
    /// are; absent, the program is one the image has already. The units the
    /// package enables do not start: the service is the unit atomos writes.
    #[serde(default)]
    pub package: Option<Spanned<String>>,

    /// The program and its arguments, the program by its absolute path. It
    /// runs in the foreground: systemd keeps it, and what it writes to its
    /// standard output and error is the journal's.
    pub command: Spanned<Program>,

    /// The application protocols it answers in, `https`, each on the
    /// ports its standard gives it -- or the one written after it,
    /// `postgresql/15432` -- or, for software atomos's catalogue does not
    /// describe, a transport and port, `tcp/7777`: each port opened on
    /// every network `reachable_from` names and on no other. Absent, it
    /// answers on none.
    #[serde(default)]
    pub speaks: Vec<Spanned<Spoken>>,

    /// The port numbers it answered on before it said what it speaks:
    /// refused wherever it is written (Q-336).
    #[serde(default)]
    pub ports: Removed<ServicePorts>,

    /// The networks that reach what it speaks. Required with `speaks`, and
    /// refused without it.
    #[serde(default)]
    pub reachable_from: Vec<Spanned<String>>,

    /// The countries the internet reaches its ports from, each ISO 3166's
    /// code in capitals: a narrowing of a network `reachable_from` names
    /// that the internet reaches into, by DB-IP's database, fetched and
    /// kept current by the machine (decision 0092). Absent, the whole
    /// internet; refused where no network it is reached from is one the
    /// internet reaches into.
    #[serde(default)]
    pub countries: Vec<Spanned<String>>,

    /// The paths it reads beyond the system's own files, each of which has to
    /// be there for it to start -- and is waited for, where a mount brings
    /// it. Read-only, as everything is to it.
    #[serde(default)]
    pub reads: Vec<Spanned<String>>,

    /// The endpoint it serves its own metrics at, where it serves any
    /// (decision 0278 section 1).
    #[serde(default)]
    pub metrics: Option<Spanned<Metrics>>,

    /// The dashboards people wrote for it, each a file of the project's
    /// repository, by its path from this file (decision 0278 section 7).
    #[serde(default)]
    pub dashboards: Vec<Spanned<String>>,

    /// The devices it opens, each a word of the one vocabulary it shares
    /// with the kiosk ([`super::devices`], Q-193): `gpio`, `serial`, ...
    /// -- but `tun`, whose tunnel no service could make. Absent, none: a
    /// `/dev` of its own, with the pseudo devices alone.
    #[serde(default)]
    pub devices: Vec<Spanned<Device>>,

    /// The other services of the project's it requires, by their names: it
    /// is started after each of them, is not started where one of them
    /// fails to start, and is stopped or restarted with one that is on
    /// purpose (`Requires=`, `After=`). Absent, none.
    #[serde(default)]
    pub requires: Vec<Spanned<String>>,

    /// The memory it needs at most, a size: its unit is throttled above it
    /// (`MemoryHigh=`), never ended for it, and may run as many tasks as
    /// an eighth of it holds processes of
    /// [`atomos_layer_memory::PROCESS_COST`] each ([`bounds`], decision
    /// 0411 item 8). Absent, [`SERVICE_MEMORY`]. Refused below
    /// [`SERVICE_MEMORY_LEAST`]. It counts into the image's least memory,
    /// which is one whose workload is throttled above it and the room its
    /// siblings take ([`SERVICE_SIBLINGS_ROOM`], Q-505).
    #[serde(default)]
    pub memory_needed: Option<Spanned<Size>>,
}

/// The memory a service of the operator's is throttled above where it says
/// none (`memory_needed:`): 256 MiB, what a server of the web, a database's
/// small instance or a program of the operator's holds at work with room.
/// Like a need it says, it counts into the image's least memory, which is
/// one whose workload is throttled above it and [`SERVICE_SIBLINGS_ROOM`]
/// (Q-505: an image's
/// requirements derive from what it contains), so that one service at its
/// bound never throttles the workload alone and a plain `services:` entry
/// builds on every machine (decision 0411 item 8, decision 0152 item 4;
/// the coordinator's ruling of 2026-12-31).
pub const SERVICE_MEMORY: u64 = 256 << 20;

/// The room the workload's throttle keeps above the throttle of the
/// largest service of the operator's, for the units beside it: 83 MiB. It
/// is what the sibling of `exhaustion:runaway_service` -- a claim made about
/// every image until it was taken off untyped (ordersheld-r27-4; roadmap
/// M4.331) -- held at its most beside a service at its bound: the
/// 64 MiB `atomos-testd listen` takes for each request it answers
/// (`held/`), and what the workload held beside the runaway between
/// requests, its runaway at its own throttle -- both read in measurement
/// 0570 ("The runaway's sibling") -- with a quarter to spare, rounded up to
/// whole mebibytes, as a measured unit's throttle is. Without it, a machine at the
/// image's least memory throttles its workload whole when one service
/// stands at its bound and a sibling takes its working memory -- speed-r8's
/// outage, which the throttle of each service is for (decision 0411 item 8,
/// the coordinator's ruling on unitbounds' interdiff review, 2026-12-31).
/// It counts into the image's least memory with the services' throttles
/// (Q-505).
pub const SERVICE_SIBLINGS_ROOM: u64 = 83 << 20;

/// The least a service may say it needs: 16 MiB, below which a throttle
/// takes back the pages of the program's own code as it runs it.
pub const SERVICE_MEMORY_LEAST: u64 = 16 << 20;

/// The bounds of a service that says it needs `memory` bytes: throttled
/// above them, and as many tasks as an eighth of them holds processes of
/// [`atomos_layer_memory::PROCESS_COST`] each -- decision 0152 item 4's rule
/// for the workload's tasks, half of its throttle, for a service that shares
/// the workload with three more of its size: the workload's own bound of
/// tasks counts every unit's (`workload-tasks-beyond-its-bound`), and a
/// service's processes share its memory with its heap and its files' pages.
#[must_use]
pub fn bounds(memory: u64) -> (u64, u32) {
    let tasks = (memory / 8 / atomos_layer_memory::PROCESS_COST).max(1);
    (memory, u32::try_from(tasks).unwrap_or(u32::MAX))
}

/// Where a service keeps what lasts beyond a stop, `/var/lib/<name>`: its
/// state directory, which a dataset named by it holds on a machine with a
/// pool (decision 0094).
#[must_use]
pub fn state_of(name: &str) -> String {
    format!("/var/lib/{name}")
}

impl Described for Service {
    const BLOCK: &'static Block = {
        let (
            name,
            package,
            command,
            speaks,
            ports,
            reachable_from,
            countries,
            reads,
            metrics,
            dashboards,
            devices,
            requires,
            memory_needed,
        ) = match None::<&Self> {
            Some(Self {
                name,
                package,
                command,
                speaks,
                ports,
                reachable_from,
                countries,
                reads,
                metrics,
                dashboards,
                devices,
                requires,
                memory_needed,
            }) => (
                Some(name),
                Some(package),
                Some(command),
                Some(speaks),
                Some(ports),
                Some(reachable_from),
                Some(countries),
                Some(reads),
                Some(metrics),
                Some(dashboards),
                Some(devices),
                Some(requires),
                Some(memory_needed),
            ),
            None => (
                None, None, None, None, None, None, None, None, None, None, None, None, None,
            ),
        };
        &Block {
            name: "Service",
            help: "One service.",
            closed: true,
            fields: &[
                Field::of(
                    name,
                    "name",
                    Kind::Identity,
                    Absence::Refused("the service's name, its unit's"),
                    "What the operator calls it: its unit is `<name>.service`, and its directories \
                        `/run/<name>` and `/var/lib/<name>`.",
                ),
                Field::of(
                    package,
                    "package",
                    Kind::Fact,
                    Absence::Nothing("none: the program is one the image has already"),
                    "The Debian package that brings the program, installed as packages are; \
                        absent, the program is one the image has already. The units the package \
                        enables do not start: the service is the unit atomos writes.",
                ),
                Field::of(
                    command,
                    "command",
                    Kind::Fact,
                    Absence::Refused("the program it runs; nothing else says it"),
                    "The program and its arguments, the program by its absolute path. It runs in \
                        the foreground: systemd keeps it, and what it writes to its standard \
                        output and error is the journal's.",
                ),
                Field::of(
                    speaks,
                    "speaks",
                    Kind::Opening,
                    Absence::Nothing("none: the service answers nobody"),
                    "The application protocols it answers in, `https`, each on the ports its \
                        standard gives it -- or the one written after it, `postgresql/15432` -- \
                        or, for software atomos's catalogue does not describe, a transport and \
                        port, `tcp/7777`: each port opened on every network `reachable_from` \
                        names and on no other. Absent, it answers on none.",
                ),
                Field::of(
                    ports,
                    "ports",
                    Kind::Removed,
                    Absence::Nothing(
                        "none: refused wherever it is written -- a service says what it speaks, \
                            never which port (Q-336, decision 0082)",
                    ),
                    "The port numbers it answered on before it said what it speaks: refused \
                        wherever it is written (Q-336).",
                ),
                Field::of(
                    reachable_from,
                    "reachable_from",
                    Kind::Opening,
                    Absence::Nothing(
                        "none: no network reaches it; refused missing beside `speaks`",
                    ),
                    "The networks that reach what it speaks. Required with `speaks`, and refused \
                        without it.",
                ),
                Field::of(
                    countries,
                    "countries",
                    Kind::Narrowing,
                    Absence::Nothing(
                        "the whole internet: a service is reached from every country the networks \
                            it names reach it from",
                    ),
                    "The countries the internet reaches its ports from, each ISO 3166's code in \
                        capitals: a narrowing of a network `reachable_from` names that the \
                        internet reaches into, by DB-IP's database, fetched and kept current by \
                        the machine (decision 0092). Absent, the whole internet; refused where no \
                        network it is reached from is one the internet reaches into.",
                ),
                Field::of(
                    reads,
                    "reads",
                    Kind::Fact,
                    Absence::Nothing("none: it reads the system's own files alone"),
                    "The paths it reads beyond the system's own files, each of which has to be \
                        there for it to start -- and is waited for, where a mount brings it. \
                        Read-only, as everything is to it.",
                ),
                Field::of(
                    metrics,
                    "metrics",
                    Kind::Part,
                    Absence::Nothing(
                        "none: its folder, dashboard and data sources are there all the same \
                            (decision 0278 section 1)",
                    ),
                    "The endpoint it serves its own metrics at, where it serves any (decision \
                        0278 section 1).",
                ),
                Field::of(
                    dashboards,
                    "dashboards",
                    Kind::Fact,
                    Absence::Nothing("none: the dashboard atomos makes for it alone"),
                    "The dashboards people wrote for it, each a file of the project's \
                        repository, by its path from this file (decision 0278 section 7).",
                ),
                Field::of(
                    devices,
                    "devices",
                    Kind::Opening,
                    Absence::Nothing("none: a `/dev` of its own, with the pseudo devices alone"),
                    "The devices it opens, each a word of the one vocabulary it shares with the \
                        kiosk -- but `tun`, whose tunnel no service could make.",
                ),
                Field::of(
                    requires,
                    "requires",
                    Kind::Fact,
                    Absence::Nothing(
                        "none: it is started on its own, after nothing of the project's",
                    ),
                    "The other services of the project's it requires, by their names: it is \
                        started after each of them, is not started where one of them fails to \
                        start, and is stopped or restarted with one that is on purpose \
                        (`Requires=`, `After=`).",
                ),
                Field::of(
                    memory_needed,
                    "memory_needed",
                    Kind::Fact,
                    Absence::Assumed(
                        "256MiB: its unit is throttled above it, and runs as many tasks as an \
                            eighth of it holds processes",
                    ),
                    "The memory it needs at most, a size, `1GiB`: its unit is throttled above it, \
                        never ended for it, and runs as many tasks as an eighth of it holds \
                        processes of 280 KiB each (decision 0411 item 8). Refused below 16MiB. It \
                        counts into the image's least memory, which is one whose workload is \
                        throttled above it and 83MiB more, the room its siblings take.",
                ),
            ],
        }
    };
}

impl Service {
    /// What its unit is throttled above, in bytes, and how many tasks it may
    /// run: what it says it needs, or [`SERVICE_MEMORY`] ([`bounds`]).
    #[must_use]
    pub fn bounds(&self) -> (u64, u32) {
        bounds(
            self.memory_needed
                .as_ref()
                .map_or(SERVICE_MEMORY, |memory| memory.value.bytes()),
        )
    }

    /// Its unit's name, `<name>.service`.
    #[must_use]
    pub fn unit(&self) -> String {
        format!("{}.service", self.name.value)
    }

    /// Its ports, each with the entry of `speaks` it follows from.
    pub fn ports(&self) -> impl Iterator<Item = (Port, &Spanned<Spoken>)> {
        self.speaks.iter().flat_map(|spoken| {
            spoken
                .value
                .ports()
                .into_iter()
                .map(move |port| (port, spoken))
        })
    }

    /// Whether it answers on a port below [`PRIVILEGED`], and so is granted
    /// the capability that binds one.
    #[must_use]
    pub fn binds_privileged(&self) -> bool {
        self.ports().any(|(port, _)| port.number < PRIVILEGED)
    }
}

/// Check every service on its own terms. Whether its networks are declared,
/// whether its ports are another's, whether its package is listed twice, is
/// coherence.
///
/// # Errors
///
/// The first [`Error::Invalid`] found.
pub(super) fn validate(path: &str, config: &Config) -> Result<(), Error> {
    let services = &config.services;
    for (index, service) in services.iter().enumerate() {
        named(
            path,
            "services.name",
            &service.name,
            ACCOUNT_NAME,
            "names the service's unit, <name>.service, the account it runs as, and its \
             directories under /run and /var/lib",
        )?;
        if service.name.value.starts_with(ATOMOS_OWN) {
            return Err(invalid(
                path,
                &service.name,
                "services.name",
                "a name atomos's own units have",
                "a name that does not begin with atomos-",
                "every unit atomos writes for itself begins with atomos-; name the service for \
                 what it is, and it can never be one of them",
            ));
        }
        if APPARMOR_RESERVED.contains(&service.name.value.as_str()) {
            return Err(invalid(
                path,
                &service.name,
                "services.name",
                "a name AppArmor keeps for itself",
                "a name AppArmor does not keep",
                "the service's AppArmor profile is laid under /etc/apparmor.d by its name, where \
                 the parser keeps a directory of this name, or the kernel a profile; name the \
                 service for what it is",
            ));
        }
        if services[..index]
            .iter()
            .any(|earlier| earlier.name.value == service.name.value)
        {
            return Err(invalid(
                path,
                &service.name,
                "services.name",
                "the same service twice",
                "each service once, by a name of its own",
                "two services of one name would be one unit written twice; merge them, or name \
                 each for what it is",
            ));
        }
        if let Some(package) = &service.package {
            super::packages::package_name(path, package, "services.package")?;
        }
        no_postgresql_server(path, service)?;
        speaks(path, service)?;
        countries(path, service)?;
        reads(path, service)?;
        super::observation::validate(
            path,
            "services",
            service.metrics.as_ref(),
            &service.dashboards,
        )?;
        its_directory_is_no_system_s(path, config, service)?;
        devices(path, service)?;
        requires(path, service)?;
        memory(path, service)?;
    }
    Ok(())
}

/// The memory it says it needs, where it says one: no less than
/// [`SERVICE_MEMORY_LEAST`], below which its throttle would take back the
/// pages of its own code as it runs them.
fn memory(path: &str, service: &Service) -> Result<(), Error> {
    let Some(memory) = &service.memory_needed else {
        return Ok(());
    };
    if memory.value.bytes() >= SERVICE_MEMORY_LEAST {
        return Ok(());
    }
    Err(crate::error::Invalid {
        path: path.to_owned(),
        location: at(memory),
        field: "services.memory_needed".to_owned(),
        problem: "less memory than a program's own code takes as it runs".to_owned(),
        expected: "16MiB or more".to_owned(),
        found: memory.value.to_string(),
        remedy: "say the most the service holds at work, with room: its unit is throttled above \
                 it, and a throttle below a program's own pages makes it read them again at every \
                 turn"
            .to_owned(),
    }
    .at())
}

/// Its state directory, `/var/lib/<name>`, is no place the machine keeps
/// state in but its own, and holds none and lies in none: read from the
/// list the machine's datasets are made from
/// ([`Config::state_directories_beside`]) -- a service named `kea` would
/// share Kea's leases with it, one named `systemd` would lie over the
/// clock's dataset, one named `rancher` over k3s's, one named `kubelet`
/// would be given the pods' volumes, one named `dpkg` the packages'
/// database.
fn its_directory_is_no_system_s(
    path: &str,
    config: &Config,
    service: &Service,
) -> Result<(), Error> {
    let name = &service.name.value;
    let state = state_of(name);
    let Some(system) = config
        .state_directories_beside(name)
        .into_iter()
        .find(|kept| super::storage::meet(&state, kept))
    else {
        return Ok(());
    };
    Err(crate::error::Invalid {
        path: path.to_owned(),
        location: at(&service.name),
        field: "services.name".to_owned(),
        problem: format!("a state directory, {state}, at the image's or atomos's own {system}"),
        expected: "a name whose directory under /var/lib is the service's alone".to_owned(),
        found: format!("{:?}", service.name.value),
        remedy: "name the service for what it serves: what it keeps is a dataset of its own, \
                 mounted at /var/lib/<name>, and a place the image or atomos keeps there is \
                 never two programs'"
            .to_owned(),
    }
    .at())
}

/// Its devices: each once, and none a service could not use. A tunnel is
/// made by the power to administer the network, which no service of the
/// project's is granted (§12): `tun` would open a file and nothing with it.
fn devices(path: &str, service: &Service) -> Result<(), Error> {
    if let Some(tun) = service
        .devices
        .iter()
        .find(|word| word.value == Device::Tun)
    {
        return Err(crate::error::Invalid {
            path: path.to_owned(),
            location: at(tun),
            field: "services.devices".to_owned(),
            problem: "a tunnel device for a service".to_owned(),
            expected: "the devices a service opens without root's power, such as gpio or serial"
                .to_owned(),
            found: format!("{:?}", tun.value),
            remedy: "making a tunnel takes the power to administer the network, which no service \
                     of the project's is granted (CONTRIBUTING section 12); a VPN is atomos's own \
                     -- `wireguard` -- and a program that makes its own tunnels runs in a \
                     virtual machine"
                .to_owned(),
        }
        .at());
    }
    once(path, &service.devices, "services.devices", "device")
}

/// The services it requires: each by a service's name, once, and never
/// itself. Whether each is one the file declares, and whether the
/// requirements go round, is coherence.
fn requires(path: &str, service: &Service) -> Result<(), Error> {
    for required in &service.requires {
        named(
            path,
            "services.requires",
            required,
            NAME,
            "names another service of the project's, by the name it is declared with",
        )?;
        if required.value == service.name.value {
            return Err(invalid(
                path,
                required,
                "services.requires",
                "a service that requires itself",
                "the names of the other services it requires",
                "a service is started after what it requires, and nothing is started after \
                 itself; take its own name away",
            ));
        }
    }
    once(path, &service.requires, "services.requires", "service")
}

/// Its countries, each one ISO 3166 knows, in capitals, once -- and none
/// for a service nothing reaches.
fn countries(path: &str, service: &Service) -> Result<(), Error> {
    for country in &service.countries {
        if country.value.len() != 2 || !crate::country::is_known(&country.value) {
            return Err(invalid(
                path,
                country,
                "services.countries",
                "not a country code",
                "an ISO 3166 alpha-2 code in capitals, such as DE, AT or CH",
                "a country is named as ISO 3166 writes it, in capitals: de is a language, DE a \
                 country",
            ));
        }
    }
    once(path, &service.countries, "services.countries", "country")?;
    match (service.countries.first(), service.reachable_from.first()) {
        (Some(country), None) => Err(invalid(
            path,
            country,
            "services.countries",
            "a narrowing of nothing",
            "the networks that reach the service, under reachable_from",
            "countries narrow what the internet reaches the service from; a service nothing \
             reaches is reached from no country, so take them away or name its networks",
        )),
        _ => Ok(()),
    }
}

/// Its program is no PostgreSQL server's, and none that starts one: the one
/// way PostgreSQL runs is `CloudNativePG`'s ([`POSTGRESQL_REFUSED`]). Read by
/// the program's file name, wherever it lies, so that a copy or a version's
/// own directory (`/usr/lib/postgresql/17/bin/postgres`) is the same server.
fn no_postgresql_server(path: &str, service: &Service) -> Result<(), Error> {
    let server = service
        .command
        .value
        .words()
        .iter()
        .take(1)
        .find(|program| {
            program
                .rsplit('/')
                .next()
                .is_some_and(|name| POSTGRESQL_SERVERS.contains(&name))
        });
    let Some(program) = server else {
        return Ok(());
    };
    Err(crate::error::Invalid {
        path: path.to_owned(),
        location: at(&service.command),
        field: "services.command".to_owned(),
        problem: "a PostgreSQL server run natively".to_owned(),
        expected: "a program that is no PostgreSQL server and starts none".to_owned(),
        found: program.clone(),
        remedy: format!("{POSTGRESQL_REFUSED}. Take the service out"),
    }
    .at())
}

/// What it speaks, each entry once and no port twice; its networks, each
/// once; and the two together or neither.
fn speaks(path: &str, service: &Service) -> Result<(), Error> {
    for (index, spoken) in service.speaks.iter().enumerate() {
        let earlier = service.speaks[..index].iter().find_map(|earlier| {
            let theirs = earlier.value.ports();
            spoken
                .value
                .ports()
                .into_iter()
                .find(|port| theirs.contains(port))
                .map(|port| (earlier, port))
        });
        let Some((earlier, port)) = earlier else {
            continue;
        };
        // The same entry twice is the plainest case of a port twice, and
        // said as what it is.
        let (problem, expected, remedy) = if earlier.value == spoken.value {
            (
                "the same protocol twice",
                "each protocol once",
                format!(
                    "{} is written at line {} already: delete one of them, as naming it twice \
                     adds nothing",
                    earlier.value,
                    earlier.defined.line()
                ),
            )
        } else {
            (
                "the same port twice",
                "each port once",
                format!(
                    "{} answers on {} already, at line {}: one program binds a port once -- \
                     take one of them away, or write the port the other answers on after it",
                    earlier.value,
                    port.written(),
                    earlier.defined.line()
                ),
            )
        };
        return Err(crate::error::Invalid {
            path: path.to_owned(),
            location: at(spoken),
            field: "services.speaks".to_owned(),
            problem: problem.to_owned(),
            expected: expected.to_owned(),
            found: format!("{:?}", spoken.value.to_string()),
            remedy,
        }
        .at());
    }
    once(
        path,
        &service.reachable_from,
        "services.reachable_from",
        "network",
    )?;
    match (service.speaks.first(), service.reachable_from.first()) {
        (Some(spoken), None) => Err(crate::error::Invalid {
            path: path.to_owned(),
            location: at(spoken),
            field: "services.speaks".to_owned(),
            problem: "a protocol no network reaches".to_owned(),
            expected: "the networks that reach it, under reachable_from".to_owned(),
            found: format!("{:?}", spoken.value.to_string()),
            remedy: "what a service speaks is opened on the networks reachable_from names and \
                     on no other; name them, or take the protocol away if nothing is to reach \
                     the service"
                .to_owned(),
        }
        .at()),
        (None, Some(network)) => Err(invalid(
            path,
            network,
            "services.reachable_from",
            "a network that reaches nothing",
            "what the service speaks, under speaks",
            "reachable_from opens what the service speaks on the networks it names; name the \
             protocols it answers in, or take the networks away",
        )),
        _ => Ok(()),
    }
}

/// What it reads: each an absolute path, once, outside the trees every service
/// reads already and those no service may read, and with no whitespace, which
/// a unit's list of paths and systemd's answer about it would split at.
fn reads(path: &str, service: &Service) -> Result<(), Error> {
    for read in &service.reads {
        validate_absolute_path(path, read, "services.reads")?;
        let text = read.value.as_str();
        if text == "/" {
            return Err(invalid(
                path,
                read,
                "services.reads",
                "the whole file system",
                "the directories it reads, such as /srv/releases",
                "every service reads the system's own files already, read-only; name the \
                 directories of data it reads, and nothing more",
            ));
        }
        if text.contains(char::is_whitespace) {
            return Err(invalid(
                path,
                read,
                "services.reads",
                "a path with whitespace in it",
                "a path without spaces or tabs, such as /srv/releases",
                "the path is one of a unit's list of paths, and systemd says them back apart by \
                 spaces; name a directory without one",
            ));
        }
        if let Some((tree, why)) = NOT_READ
            .iter()
            .find(|(tree, _)| text == *tree || text.starts_with(&format!("{tree}/")))
        {
            return Err(invalid(
                path,
                read,
                "services.reads",
                &format!("a path under {tree}"),
                "a directory of data, such as /srv/releases",
                &format!("{tree} is {why}"),
            ));
        }
    }
    once(path, &service.reads, "services.reads", "path")
}

/// A refusal at `value`, which is quoted as found.
fn invalid(
    path: &str,
    value: &Spanned<String>,
    field: &str,
    problem: &str,
    expected: &str,
    remedy: &str,
) -> Error {
    crate::error::Invalid {
        path: path.to_owned(),
        location: at(value),
        field: field.to_owned(),
        problem: problem.to_owned(),
        expected: expected.to_owned(),
        found: format!("{:?}", value.value),
        remedy: remedy.to_owned(),
    }
    .at()
}
