// SPDX-License-Identifier: Apache-2.0

//! A program run as a native service of the operator's own (M3.22, Q-314):
//! a general building block, not a module per kind of application.
//!
//! ```yaml
//! services:
//!   - name: releases
//!     package: nginx                # optional: the Debian package that brings the program
//!     command: [/usr/sbin/nginx, -e, stderr, -c, /etc/releases/nginx.conf, -g, "daemon off;"]
//!     ports: [tcp/80]
//!     reachable_from: [home]
//!     reads: [/srv/work/releases]
//! ```
//!
//! A service the internet reaches may be narrowed to the countries its
//! senders are in, `countries: [DE, AT, CH]` (decision 0092): an additional
//! factor against the internet's noise, never the protection itself -- a
//! sender abroad behind a VPN at home is let through, and a sender at home
//! whom DB-IP places abroad is not.
//!
//! What a service *is* is said here: its program, where the program comes
//! from, the ports it answers on and the networks that reach them, and what it
//! reads beyond the system's own files. How it is confined is not: the unit is
//! written by the unit module, under the baseline every unit of atomos's
//! carries, and nothing here can loosen it (§12, §5b). Its own configuration
//! file comes through `files`, as every file the operator ships does.

use atomos_yaml::Spanned;
use serde::Deserialize;

use super::firewall::{Port, parse_port};
use super::units::{NAME, Program, named};
use super::{at, once, validate_absolute_path};
use crate::error::Error;
use crate::schema::registry::{Absence, Block, Described, Field, Kind};

/// The first port nobody but root binds: a service that answers on one below
/// it is granted the one capability that binds it, and nothing else.
pub const PRIVILEGED: u16 = 1024;

/// What every unit atomos writes for itself begins with: no service the
/// operator names may, so that its unit and its directories are never one of
/// atomos's own.
pub const ATOMOS_OWN: &str = "atomos-";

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
#[derive(Debug, Deserialize)]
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

    /// The ports it answers on, `tcp/80`, each opened on every network
    /// `reachable_from` names and on no other. Absent, it answers on none.
    #[serde(default)]
    pub ports: Vec<Spanned<String>>,

    /// The networks that reach its ports. Required with `ports`, and refused
    /// without them.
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
}

impl Described for Service {
    const BLOCK: &'static Block = {
        let (name, package, command, ports, reachable_from, countries, reads) = match None::<&Self>
        {
            Some(Self {
                name,
                package,
                command,
                ports,
                reachable_from,
                countries,
                reads,
            }) => (
                Some(name),
                Some(package),
                Some(command),
                Some(ports),
                Some(reachable_from),
                Some(countries),
                Some(reads),
            ),
            None => (None, None, None, None, None, None, None),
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
                    Absence::Nothing("none"),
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
                    ports,
                    "ports",
                    Kind::Opening,
                    Absence::Nothing("none: the service answers nobody"),
                    "The ports it answers on, `tcp/80`, each opened on every network \
                        `reachable_from` names and on no other. Absent, it answers on none.",
                ),
                Field::of(
                    reachable_from,
                    "reachable_from",
                    Kind::Opening,
                    Absence::Nothing("none"),
                    "The networks that reach its ports. Required with `ports`, and refused without \
                        them.",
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
                    Absence::Nothing("none"),
                    "The paths it reads beyond the system's own files, each of which has to be \
                        there for it to start -- and is waited for, where a mount brings it. \
                        Read-only, as everything is to it.",
                ),
            ],
        }
    };
}

impl Service {
    /// Its unit's name, `<name>.service`.
    #[must_use]
    pub fn unit(&self) -> String {
        format!("{}.service", self.name.value)
    }

    /// Its ports, each with where it is written: those level one accepted,
    /// which is every one after the check.
    pub fn ports(&self) -> impl Iterator<Item = (Port, &Spanned<String>)> {
        self.ports
            .iter()
            .filter_map(|written| parse_port(&written.value).map(|port| (port, written)))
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
pub(super) fn validate(path: &str, services: &[Service]) -> Result<(), Error> {
    for (index, service) in services.iter().enumerate() {
        named(
            path,
            "services.name",
            &service.name,
            NAME,
            "names the service's unit, <name>.service, and its directories under /run and \
             /var/lib",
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
        ports(path, service)?;
        countries(path, service)?;
        reads(path, service)?;
    }
    Ok(())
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

/// Its ports, each a port; its networks, each once; and the two together or
/// neither.
fn ports(path: &str, service: &Service) -> Result<(), Error> {
    for port in &service.ports {
        if parse_port(&port.value).is_none() {
            return Err(invalid(
                path,
                port,
                "services.ports",
                "not a port",
                "tcp/<port> or udp/<port>, such as tcp/80",
                "TCP and UDP are the only protocols a machine answers on; a port with its \
                 protocol is written tcp/80, never 80/tcp or a service's name",
            ));
        }
    }
    once(path, &service.ports, "services.ports", "port")?;
    once(
        path,
        &service.reachable_from,
        "services.reachable_from",
        "network",
    )?;
    match (service.ports.first(), service.reachable_from.first()) {
        (Some(port), None) => Err(invalid(
            path,
            port,
            "services.ports",
            "a port no network reaches",
            "the networks that reach it, under reachable_from",
            "a port is opened on the networks reachable_from names and on no other; name them, \
             or take the port away if nothing is to reach the service",
        )),
        (None, Some(network)) => Err(invalid(
            path,
            network,
            "services.reachable_from",
            "a network that reaches no port",
            "the ports it reaches, under ports",
            "reachable_from opens the service's ports on the networks it names; name the ports \
             it answers on, or take the networks away",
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
