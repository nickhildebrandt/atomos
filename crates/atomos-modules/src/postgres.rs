// SPDX-License-Identifier: Apache-2.0

//! `postgres` — the machine's PostgreSQL (Q-141, Q-257): Debian's programs,
//! run by units of atomos's own.
//!
//! ## What this module decides, and no caller can
//!
//! - **A socket, and no port** (master prompt §20): the server listens on no
//!   address, and is reached through `/run/postgresql` alone, by `peer` -- the
//!   account a client runs as is the role it is. The access file says that
//!   and nothing else: no `trust`, no password over a socket.
//! - **Over a network, a certificate and nothing else** (Q-264), where
//!   `postgres.clients` names a client: TLS 1.3 alone, with a certificate
//!   for the machine's names the keyring issues from the internal CA at
//!   every start, and each client let in as the role of its name by `cert`
//!   -- a certificate of the PostgreSQL clients' authority, which `atomos
//!   vault postgres` issues and the server trusts alone (Q-285) -- for the
//!   databases it uses, from its networks' ranges. Never a password. The
//!   server listens on every address, and the firewall opens its port on
//!   the clients' networks alone: an address given at boot is not one to
//!   bind to before it is there.
//! - **The configuration is the build's**: `postgresql.conf`, the access file
//!   and the ident file under `/etc/atomos/postgresql/`, read where the build
//!   wrote them, so a claim reads what the server reads. Debian's cluster
//!   directory under `/etc/postgresql/` is not made.
//! - **Every line in the journal** (§12): the server writes to its standard
//!   error, which systemd keeps. Debian's `pg_ctlcluster` writes a log file
//!   under `/var/log/postgresql/`, which the journal rule forbids, so the
//!   server is run by a unit of this module's, `Type=notify`, and told to
//!   stop as PostgreSQL's own documentation writes its unit. Debian's
//!   `postgresql.service`, which its script enables, the package facility
//!   takes back after the install, as it takes back every unit a script
//!   enables (Q-398).
//! - **The data area is made at the first boot that finds it empty**, by
//!   `initdb` -- the one thing a first boot makes that belongs nowhere else
//!   (master prompt §14) -- on the first pool, in a dataset of its own; and
//!   a data area of another major is left as it is, and the server is not
//!   started, naming both (Q-141).
//! - **What the package's scripts make in the build is taken out again**: the
//!   cluster `pg_createcluster` made, and its log. The snakeoil key and
//!   certificate `ssl-cert` made, which would be the same in every image, the
//!   package facility takes out after every install, whoever asked for the
//!   package, and nothing makes again ([`crate::machine_unique`]): the
//!   server here reads neither.
//! - **Each declared database, and the role that owns it**, logging in as
//!   nobody (Q-216), made at every boot where missing and never dropped; no
//!   database is open to every role.
//! - **No code compiled at run time** (`jit = off`): compiling a query makes
//!   memory writable and then executable, which every unit here forbids.

use std::fmt::Write as _;

use atomos_config::schema::Config;
use atomos_config::schema::postgres::{self, ACCOUNT, DECLARING};
use atomos_config::schema::units::Memory;
use atomos_modulekit::build::Build;
use atomos_modulekit::material::Generated;
use atomos_modulekit::module::{Error, Module};
use atomos_modulekit::rootfs::Rootfs;
use atomos_modulekit::step::Step;

use crate::apt::{self, Request};
use crate::systemd::{self, Directories, Kind, Network, Restart, Service, Stopped, User};
use crate::systemfile::{self, SystemFile};

/// The name the configuration and the build log use.
pub const ID: &str = "postgres";

/// What is installed: Debian's PostgreSQL, whose major moves with the
/// release (Q-141).
const PACKAGE: &str = "postgresql";

/// The major of each Debian release this module knows, by the codename its
/// `os-release` says. The module reads the release out of the image, as the
/// package module does, and a release it does not know is refused rather than
/// guessed at.
const MAJORS: [(&str, u32); 1] = [("trixie", 17)];

/// The server's unit; the one that declares the databases is the schema's
/// [`DECLARING`], which what uses them waits for.
const SERVER: &str = "atomos-postgresql";

/// Where the build writes what the server reads.
const CONFIGURATION: &str = "/etc/atomos/postgresql";

/// What makes the data area at the first boot that finds it empty.
const CLUSTER: &str = "/usr/lib/atomos/postgresql-cluster";

/// What declares the databases and their owners.
const DECLARED: &str = "/usr/lib/atomos/postgresql-databases.sql";

/// Debian's unit, which runs every cluster through `pg_ctlcluster`: never
/// started on a machine this module serves, where the server is [`SERVER`],
/// and named so that a build that leaves it disabled names this module.
const DEBIANS: &str = "postgresql.service";

/// The step's input that names the databases, a line each.
const DATABASES: &str = "databases";

/// The step's input that names the pool the data is kept on.
const KEPT: &str = "kept_on";

/// The settings the configuration may give (Q-258), as the step's inputs:
/// the shared buffers -- `share <per cent>` or `size <KiB>` -- the
/// connections, and the two limits in milliseconds, nothing for none.
const MEMORY: &str = "memory";
const CONNECTIONS: &str = "connections";
const TIMEOUT: &str = "timeout";
const LOGGED_AFTER: &str = "logged_after";

/// The step's input that names each client over a network (Q-264): its
/// role, a database, `read` or `write`, and the ranges it connects from,
/// apart by commas -- a line each.
const CLIENTS: &str = "clients";

/// The step's input that names what the server's certificate is for, apart
/// by commas, where a client is named.
const NAMES: &str = "names";

/// Where systemd puts what the server is given as it starts it: the
/// certificate it serves, its key, and the authority its clients'
/// certificates are of.
const CREDENTIALS: &str = "/run/credentials/atomos-postgresql.service";
const CERTIFICATE: &str = "server.pem";
const KEY: &str = "server.key";
const AUTHORITY: &str = "clients.pem";

/// The keyring's table, that the server may be issued them.
const TABLE: &str = "/etc/atomos/credentials.d/postgres";

/// What works out the server's share of the machine's memory at every
/// start, and where it writes it, which the configuration reads.
const SHARING: &str = "/usr/lib/atomos/postgresql-memory";
const SHARED: &str = "/run/postgresql/memory.conf";

/// The module.
#[derive(Debug)]
pub struct Postgres;

impl Module for Postgres {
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
        &[systemfile::ID, systemd::ID, apt::ID]
    }

    /// Debian's unit for PostgreSQL, which this module keeps from running:
    /// its server runs as a unit of its own.
    fn package_units(&self) -> &'static [&'static str] {
        &[DEBIANS]
    }

    fn steps(&self, config: &Config, _generated: &Generated) -> Result<Vec<Step>, Error> {
        let Some(block) = &config.postgres else {
            return Ok(Vec::new());
        };
        let names: Vec<&str> = block
            .value
            .databases
            .iter()
            .map(|database| database.name.value.as_str())
            .collect();
        let step = apt::installing(
            Step::new(
                ID,
                format!("Serve PostgreSQL's databases: {}", names.join(", ")),
                crate::limits::INSTALLS,
            ),
            [PACKAGE],
        )
        .declared("postgres", atomos_config::schema::at(block))
        .with(DATABASES, names.join("\n"))
        .with(
            MEMORY,
            match block.value.memory() {
                Memory::Share(share) => format!("share {}", share.percent()),
                Memory::Size(size) => format!("size {}", size.bytes() / 1024),
            },
        )
        .with(CONNECTIONS, block.value.connections().to_string())
        .with(TIMEOUT, limit(block.value.timeout()))
        .with(LOGGED_AFTER, limit(block.value.logged_after()));
        let step = match postgres::served_names(config) {
            Some(names) => step
                .with(CLIENTS, clients(config, &block.value))
                .with(NAMES, names.join(",")),
            None => step,
        };
        let step = if crate::backup::runs(config) {
            step.with(CHECKPOINTED, String::new())
        } else {
            step
        };
        Ok(vec![match config.postgres_pool() {
            Some(pool) => step.with(KEPT, pool.name.value.clone()),
            None => step,
        }])
    }

    fn run(&self, step: &Step, build: &mut Build<'_>) -> Result<(), Error> {
        let clients: Vec<Client<'_>> = step
            .inputs
            .get(CLIENTS)
            .map_or_default(|lines| lines.lines().filter_map(client).collect());
        let databases: Vec<&str> = step
            .inputs
            .get(DATABASES)
            .map_or_default(|names| names.lines().collect());
        if databases.is_empty() {
            return Err(Error::Unsupported {
                module: ID,
                problem: "a step with no database in it, which the planner does not produce"
                    .to_owned(),
            });
        }
        let major = major(build.image)?;
        let settings = Settings::of(step)?;
        let names = step.inputs.get(NAMES).filter(|_| !clients.is_empty());
        apt::install(build, &Request::of([PACKAGE])?)?;
        // Debian's unit stays as the package facility left it after the
        // install, disabled: the server is this module's own unit (Q-398).
        take_away_what_the_package_brought(build.image, major)?;
        configured(build.image, major, &settings, (&clients, names.is_some()))?;
        build
            .image
            .write(CLUSTER, cluster(major).as_bytes(), 0o755)
            .map_err(|error| Error::tree(ID, "the script that makes the data area", error))?;
        if let Some(share) = settings.share {
            build
                .image
                .write(SHARING, sharing(share).as_bytes(), 0o755)
                .map_err(|error| Error::tree(ID, "the script that shares the memory", error))?;
        }
        // SQL, whose comments begin with two dashes: the header is its own.
        systemfile::install_value(
            build.image,
            &SystemFile {
                path: DECLARED.to_owned(),
                contents: declared(&databases, &clients),
                because: "the databases postgres.databases declares, each with the role that \
                          owns it"
                    .to_owned(),
            },
        )?;
        let kept: Vec<String> = step
            .inputs
            .get(KEPT)
            .map(|_| postgres::DIRECTORY.to_owned())
            .into_iter()
            .collect();
        if let Some(names) = names {
            issued(build.image, names)?;
        }
        systemd::install(
            build.image,
            &server(major, kept, settings.share.is_some(), names.is_some()),
        )?;
        systemd::install(build.image, &declaring(major))?;
        if step.inputs.contains_key(CHECKPOINTED) {
            systemd::install(build.image, &checkpoint(major))?;
        }
        Ok(())
    }
}

/// The step's input that says the machine backs its pools up, and the server
/// is to write out what it holds before each snapshot (V6).
const CHECKPOINTED: &str = "checkpointed";

/// The unit that has the server write out every change it holds before the
/// backup snapshots its databases' dataset (round 15, V6): a `CHECKPOINT`,
/// which blocks nothing, as its superuser over the socket. The snapshot is
/// then the state after a power cut with nothing left to replay but what came
/// after it.
pub const CHECKPOINT: &str = "atomos-backup-checkpoint";

fn checkpoint(major: u32) -> Service {
    let psql = format!("/usr/lib/postgresql/{major}/bin/psql");
    Service {
        kind: Kind::Oneshot,
        user: User::Fixed(ACCOUNT.to_owned()),
        restart: Restart::Never,
        network: Network::Unix,
        requires: vec![format!("{SERVER}.service")],
        after: vec![format!("{SERVER}.service")],
        ..Service::new(
            CHECKPOINT,
            "Have PostgreSQL write out what it holds, before the backup's snapshot",
        )
        .running(&[
            &psql,
            "--no-psqlrc",
            "--quiet",
            "--dbname=postgres",
            "--command=CHECKPOINT",
        ])
    }
}

/// The server's three files, under [`CONFIGURATION`]: its configuration,
/// the access file -- for `clients` over a network too, where it `serves`
/// them (Q-264) -- and the ident file.
fn configured(
    image: &mut Rootfs,
    major: u32,
    settings: &Settings,
    (clients, serves): (&[Client<'_>], bool),
) -> Result<(), Error> {
    for (name, contents, because) in [
        (
            "postgresql.conf",
            configuration(major, settings, serves),
            "PostgreSQL's configuration, whole (postgres, Q-141)",
        ),
        (
            "pg_hba.conf",
            access(clients),
            if clients.is_empty() {
                "who reaches which database, and how: the socket, by peer, and nothing else"
            } else {
                "who reaches which database, and how: the socket, by peer -- and each client \
                 over a network by its certificate alone (Q-264)"
            },
        ),
        (
            "pg_ident.conf",
            IDENT.to_owned(),
            "no account is mapped to a role of another name",
        ),
    ] {
        systemfile::install(
            image,
            &SystemFile {
                path: format!("{CONFIGURATION}/{name}"),
                contents,
                because: because.to_owned(),
            },
        )?;
    }
    Ok(())
}

/// The major the image's release brings, by the codename its `os-release`
/// says.
fn major(image: &Rootfs) -> Result<u32, Error> {
    let release = apt::suite_of(image)?;
    MAJORS
        .iter()
        .find(|(codename, _)| *codename == release)
        .map(|(_, major)| *major)
        .ok_or_else(|| Error::Unsupported {
            module: ID,
            problem: format!(
                "the image is Debian {release}, whose PostgreSQL this module does not know: it \
                 knows {}",
                MAJORS
                    .iter()
                    .map(|(codename, major)| format!("{codename}'s, {major}"))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        })
}

/// The data area of `major`, as Debian lays one out: under the account's
/// home, by major and cluster.
fn data(major: u32) -> String {
    format!("{}/{major}/main", postgres::DIRECTORY)
}

/// Take out what the package's maintainer scripts made in the build sandbox,
/// which is not a machine: the cluster `pg_createcluster` made -- its
/// configuration, its data and its log. It would be the same in every image
/// built from this configuration, and the server here makes its own data
/// area at the first boot that finds none. What `ssl-cert` made beside it is
/// the package facility's to take out ([`crate::machine_unique`]).
fn take_away_what_the_package_brought(image: &mut Rootfs, major: u32) -> Result<(), Error> {
    for path in [
        format!("/etc/postgresql/{major}"),
        format!("{}/{major}", postgres::DIRECTORY),
        "/var/log/postgresql".to_owned(),
    ] {
        if image.exists(&path) {
            image.remove(&path).map_err(|error| {
                Error::tree(
                    ID,
                    format!("taking {path} out again, which the package made"),
                    error,
                )
            })?;
        }
    }
    Ok(())
}

/// Every address there is, over both families: where a client the internet
/// reaches is let in from.
const EVERYWHERE: &str = "0.0.0.0/0,::/0";

/// Each client over a network, as the step holds it (Q-264): a line for each
/// database it uses -- its role, the database, its access -- and the ranges
/// of the networks it connects from.
fn clients(config: &Config, block: &postgres::Postgres) -> String {
    let mut lines = Vec::new();
    for client in &block.clients {
        let ranges: Vec<String> = client
            .reachable_from
            .iter()
            .filter_map(|wanted| {
                config
                    .networks
                    .iter()
                    .find(|network| network.name.value == wanted.value)
            })
            .filter_map(|network| {
                // From the internet: from everywhere (Q-336).
                if network.marked_exposed().is_some() {
                    Some(EVERYWHERE.to_owned())
                } else {
                    network.inward_subnet()
                }
            })
            .collect();
        for used in &client.databases {
            lines.push(format!(
                "{}\t{}\t{}\t{}",
                client.name.value,
                used.database.value,
                if used.writes() { "write" } else { "read" },
                ranges.join(",")
            ));
        }
    }
    lines.join("\n")
}

/// One client over a network, for one database, as a line of the step's
/// input says it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Client<'a> {
    role: &'a str,
    database: &'a str,
    writes: bool,
    /// The ranges it connects from, apart by commas.
    ranges: &'a str,
}

/// One line of the clients' input.
fn client(line: &str) -> Option<Client<'_>> {
    let mut fields = line.split('\t');
    let (role, database, access, ranges) = (
        fields.next()?,
        fields.next()?,
        fields.next()?,
        fields.next()?,
    );
    Some(Client {
        role,
        database,
        writes: access == "write",
        ranges,
    })
}

/// The server given what it serves TLS with (Q-264): systemd asks the
/// keyring for the certificate it issued at this start for `names`, and its
/// key, and for the PostgreSQL clients' authority's certificate, into the
/// server's own credential directory -- and the keyring's table lets it.
fn issued(image: &mut Rootfs, names: &str) -> Result<(), Error> {
    let table = format!(
        "# Written by atomos: PostgreSQL is issued a certificate for this machine's names,\n\
         # and its key, from the instance's CA at every start, and given the authority its\n\
         # clients' certificates are of, to serve them over a network with (Q-264).\n\
         issue\t{SERVER}.service\t{CERTIFICATE}\t{KEY}\t{names}\n\
         postgres\t{SERVER}.service\t{AUTHORITY}\n"
    );
    image
        .write(TABLE, table.as_bytes(), 0o600)
        .map_err(|error| Error::tree(ID, "the table of the server's certificate", error))
}

/// A limit as the step holds it: its milliseconds, or nothing for none.
fn limit(milliseconds: Option<u64>) -> String {
    milliseconds.map_or_default(|milliseconds| milliseconds.to_string())
}

/// The settings the configuration gave, as the step holds them.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Settings {
    /// The shared buffers' share of the machine's memory, in per cent,
    /// worked out at every start -- or none where they are a size.
    share: Option<u8>,
    /// Their size, in kibibytes, where it is one.
    size: Option<u64>,
    connections: u32,
    /// The two limits, in milliseconds; PostgreSQL's 0 and -1 for none.
    timeout: Option<u64>,
    logged_after: Option<u64>,
}

impl Settings {
    fn of(step: &Step) -> Result<Self, Error> {
        let unsupported = |what: &str| Error::Unsupported {
            module: ID,
            problem: format!("a step whose {what} is none the planner produces"),
        };
        let input = |name: &str| step.inputs.get(name).ok_or_else(|| unsupported(name));
        let number = |name: &str| -> Result<Option<u64>, Error> {
            let given = input(name)?;
            if given.is_empty() {
                return Ok(None);
            }
            given.parse().map(Some).map_err(|_| unsupported(name))
        };
        let (share, size) = match input(MEMORY)?.split_once(' ') {
            Some(("share", percent)) => (
                Some(percent.parse().map_err(|_| unsupported(MEMORY))?),
                None,
            ),
            Some(("size", kibibytes)) => (
                None,
                Some(kibibytes.parse().map_err(|_| unsupported(MEMORY))?),
            ),
            _ => return Err(unsupported(MEMORY)),
        };
        Ok(Self {
            share,
            size,
            connections: input(CONNECTIONS)?
                .parse()
                .map_err(|_| unsupported(CONNECTIONS))?,
            timeout: number(TIMEOUT)?,
            logged_after: number(LOGGED_AFTER)?,
        })
    }
}

/// What works out the server's share of the machine's memory where it
/// starts, from what the kernel says it has -- `getconf`, by the system
/// call that `/proc` being hidden from the server does not hide -- in whole
/// pages of PostgreSQL's eight kibibytes, which it then takes as they are:
/// a half page it would round to the even one.
fn sharing(share: u8) -> String {
    format!(
        "#!/bin/sh\n\
         # Written by atomos: PostgreSQL's share of this machine's memory, {share}% (postgres,\n\
         # Q-258), worked out at every start, as the machine is the one it starts on.\n\
         set -eu\n\
         pages=$(getconf _PHYS_PAGES)\n\
         page=$(getconf PAGESIZE)\n\
         echo \"shared_buffers = $((pages * (page / 1024) * {share} / 100 / 8 * 8))kB\" > {SHARED}\n"
    )
}

/// The server's configuration, whole: reached over a network where it
/// `serves` a client there (Q-264).
fn configuration(major: u32, settings: &Settings, serves: bool) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "data_directory = '{}'", data(major));
    let _ = writeln!(out, "hba_file = '{CONFIGURATION}/pg_hba.conf'");
    let _ = writeln!(out, "ident_file = '{CONFIGURATION}/pg_ident.conf'");
    out.push_str("cluster_name = 'atomos'\n\n");
    if serves {
        let _ = write!(
            out,
            "# Its socket, by the account a client runs as -- and the network, for the\n\
             # clients postgres.clients names (Q-264): TLS 1.3 alone, each by its\n\
             # certificate alone. Every address, as one given at boot is not there to\n\
             # bind to before it is: the firewall opens the port on the clients'\n\
             # networks alone, and the access file lets each in from its ranges.\n\
             listen_addresses = '*'\n\
             port = {}\n",
            postgres::PORT
        );
    } else {
        out.push_str(
            "# A socket, and no port (master prompt §20): reached through /run/postgresql\n\
             # alone, by the account a client runs as.\n\
             listen_addresses = ''\n",
        );
    }
    let _ = writeln!(out, "unix_socket_directories = '{}'", postgres::SOCKET);
    if serves {
        let _ = write!(
            out,
            "# TLS 1.3 alone, its key agreed in P-384, the strongest curve every client has:\n\
             # PostgreSQL 17's ssl_ecdh_curve names one, and no post-quantum hybrid\n\
             # (decision 0066).\n\
             ssl = on\n\
             ssl_min_protocol_version = 'TLSv1.3'\n\
             ssl_ecdh_curve = 'secp384r1'\n\
             ssl_cert_file = '{CREDENTIALS}/{CERTIFICATE}'\n\
             ssl_key_file = '{CREDENTIALS}/{KEY}'\n\
             ssl_ca_file = '{CREDENTIALS}/{AUTHORITY}'\n"
        );
    } else {
        out.push_str("ssl = off\n");
    }
    out.push_str(
        "password_encryption = scram-sha-256\n\
         \n\
         # Every line in the journal (§12): to standard error, which systemd keeps, and\n\
         # no log file; systemd says when and which process, the line who and where.\n\
         log_destination = 'stderr'\n\
         logging_collector = off\n\
         log_line_prefix = '%q%u@%d '\n\
         \n\
         # No code compiled at run time: it makes memory writable and then executable,\n\
         # which the unit forbids. And no huge pages to look for, which the unit's\n\
         # view of the machine does not show.\n\
         jit = off\n\
         huge_pages = off\n",
    );
    // What the configuration gives (Q-258): its share of the memory, worked
    // out where it starts, or a size; who may connect; how long a statement
    // may run, and how long before it is logged.
    out.push_str("\n# The configuration's settings (Q-258).\n");
    match settings.size {
        // In whole pages, as the share is.
        Some(kibibytes) => {
            let _ = writeln!(out, "shared_buffers = {}kB", kibibytes / 8 * 8);
        }
        None => {
            let _ = writeln!(out, "include '{SHARED}'");
        }
    }
    let _ = writeln!(out, "max_connections = {}", settings.connections);
    let _ = writeln!(out, "statement_timeout = {}", settings.timeout.unwrap_or(0));
    let _ = writeln!(
        out,
        "log_min_duration_statement = {}",
        settings
            .logged_after
            .map_or_else(|| "-1".to_owned(), |milliseconds| milliseconds.to_string())
    );
    out
}

/// Who reaches which database, and how: the socket, by peer -- and each
/// client over a network, for the databases it uses, from its ranges, by
/// its certificate over TLS (Q-264). Never trust, never a password.
fn access(clients: &[Client<'_>]) -> String {
    if clients.is_empty() {
        return "# The socket alone, by peer: the account a client runs as is the role it is.\n\
                # No host line, as the server listens on no address, and never trust.\n\
                local\tall\tall\tpeer\n"
            .to_owned();
    }
    let mut out = String::from(
        "# The socket, by peer: the account a client runs as is the role it is. Never\n\
         # trust, and never a password.\n\
         local\tall\tall\tpeer\n",
    );
    out.push_str(
        "\n# Each client over a network (Q-264): over TLS, from its networks' ranges, for\n\
         # the databases it uses, by a certificate of the PostgreSQL clients' authority\n\
         # for its name. Nothing else is let in from a network.\n",
    );
    let mut roles: Vec<&str> = clients.iter().map(|client| client.role).collect();
    roles.dedup();
    for role in roles {
        let of: Vec<&Client<'_>> = clients
            .iter()
            .filter(|client| client.role == role)
            .collect();
        let databases: Vec<String> = of
            .iter()
            .map(|client| format!("\"{}\"", client.database))
            .collect();
        for range in of
            .first()
            .map_or_default(|client| client.ranges)
            .split(',')
            .filter(|range| !range.is_empty())
        {
            let _ = writeln!(
                out,
                "hostssl\t{}\t\"{role}\"\t{range}\tcert",
                databases.join(",")
            );
        }
    }
    out
}

/// No account mapped to a role of another name.
const IDENT: &str = "# Empty: an account reaches PostgreSQL as the role of its own name, or not.\n";

/// What makes the data area at the first boot that finds it empty -- and
/// refuses one of another major, which is left as it is (Q-141).
fn cluster(major: u32) -> String {
    let home = postgres::DIRECTORY;
    let data = data(major);
    format!(
        "#!/bin/sh\n\
         # Written by atomos: the data area of PostgreSQL {major}, made where none is\n\
         # (postgres, Q-141). One of another major is left as it is, and the server is\n\
         # not started: the upgrade is designed when a Debian release brings one.\n\
         set -eu\n\
         for found in {home}/*/main/PG_VERSION; do\n\
         \t[ -f \"$found\" ] || continue\n\
         \twas=$(cat \"$found\")\n\
         \tif [ \"$was\" != {major} ]; then\n\
         \t\techo \"$found says PostgreSQL $was, and this image runs {major}: the data is left as it is, and the server is not started\" >&2\n\
         \t\texit 1\n\
         \tfi\n\
         done\n\
         [ -f {data}/PG_VERSION ] && exit 0\n\
         mkdir -p {data}\n\
         exec /usr/lib/postgresql/{major}/bin/initdb --pgdata={data} --auth-local=peer --auth-host=reject --encoding=UTF8 --locale=C.UTF-8 --no-instructions\n"
    )
}

/// The databases and their owners, made where missing, at every boot; no
/// database open to every role, and nothing ever dropped -- and each
/// client's role, given what it uses: a writer works as the database's owner
/// (Q-216), a reader reads what is there and what the owner makes there
/// after.
fn declared(databases: &[&str], clients: &[Client<'_>]) -> String {
    let mut out = String::from(
        "-- Written by atomos: the databases postgres.databases declares (Q-141).\n\
         -- Changes here are replaced on the next build; change the configuration instead.\n\
         -- Made where missing, at every boot: a role that owns each database and logs\n\
         -- in as nobody (Q-216), and the database. Nothing is ever dropped.\n",
    );
    for name in databases {
        let owner = format!("{name}_owner");
        let _ = write!(
            out,
            "\nSELECT format('CREATE ROLE %I NOLOGIN', '{owner}')\n\
             \x20 WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = '{owner}')\\gexec\n\
             SELECT format('CREATE DATABASE %I OWNER %I', '{name}', '{owner}')\n\
             \x20 WHERE NOT EXISTS (SELECT FROM pg_database WHERE datname = '{name}')\\gexec\n\
             REVOKE ALL ON DATABASE \"{name}\" FROM PUBLIC;\n"
        );
    }
    for client in clients {
        let (role, database, writes) = (client.role, client.database, client.writes);
        let owner = format!("{database}_owner");
        let _ = write!(
            out,
            "\n-- {role}, a client over a network, {} {database}.\n\
             SELECT format('CREATE ROLE %I LOGIN', '{role}')\n\
             \x20 WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = '{role}')\\gexec\n\
             GRANT CONNECT ON DATABASE \"{database}\" TO \"{role}\";\n",
            if writes { "writing" } else { "reading" }
        );
        if writes {
            let _ = write!(
                out,
                "GRANT \"{owner}\" TO \"{role}\";\n\
                 ALTER ROLE \"{role}\" IN DATABASE \"{database}\" SET role = '{owner}';\n"
            );
        } else {
            let _ = write!(
                out,
                "\\connect \"{database}\"\n\
                 GRANT USAGE ON SCHEMA public TO \"{role}\";\n\
                 GRANT SELECT ON ALL TABLES IN SCHEMA public TO \"{role}\";\n\
                 ALTER DEFAULT PRIVILEGES FOR ROLE \"{owner}\" IN SCHEMA public GRANT SELECT ON \
                 TABLES TO \"{role}\";\n\
                 \\connect postgres\n"
            );
        }
    }
    out
}

/// The server: Debian's `postgres`, run as its account, ready when it says
/// so, and stopped as it asks to be -- after the data area is made where
/// none is, on the pool where it is kept. Where it `serves` a client over a
/// network (Q-264), reaching it, and given what it serves TLS with by the
/// keyring as it starts.
fn server(major: u32, kept: Vec<String>, shared: bool, serves: bool) -> Service {
    use atomos_config::schema::vault::GIVE;
    let program = format!("/usr/lib/postgresql/{major}/bin/postgres");
    let configuration = format!("config_file={CONFIGURATION}/postgresql.conf");
    Service {
        kind: Kind::Notify,
        user: User::Fixed(ACCOUNT.to_owned()),
        restart: Restart::OnFailure,
        stopped: Stopped::AsADatabase,
        network: if serves {
            Network::Internet
        } else {
            Network::Unix
        },
        credentials: if serves {
            [CERTIFICATE, KEY, AUTHORITY]
                .iter()
                .map(|name| ((*name).to_owned(), GIVE.to_owned()))
                .collect()
        } else {
            Vec::new()
        },
        requires: if serves {
            vec!["atomos-keyring.service".to_owned()]
        } else {
            Vec::new()
        },
        after: if serves {
            vec!["atomos-keyring.service".to_owned()]
        } else {
            Vec::new()
        },
        directories: Directories {
            state: vec!["postgresql".to_owned()],
            runtime: vec!["postgresql".to_owned()],
            ..Directories::default()
        },
        start_before: if shared {
            vec![vec![CLUSTER.to_owned()], vec![SHARING.to_owned()]]
        } else {
            vec![vec![CLUSTER.to_owned()]]
        },
        mounts: kept,
        ..Service::new(
            SERVER,
            "PostgreSQL, serving the databases the configuration declares",
        )
        .running(&[&program, "-c", &configuration])
    }
    .wanted_by("multi-user.target")
}

/// What declares the databases, once the server answers, as its superuser
/// over the socket.
fn declaring(major: u32) -> Service {
    let psql = format!("/usr/lib/postgresql/{major}/bin/psql");
    Service {
        kind: Kind::Oneshot,
        user: User::Fixed(ACCOUNT.to_owned()),
        restart: Restart::Never,
        network: Network::Unix,
        requires: vec![format!("{SERVER}.service")],
        after: vec![format!("{SERVER}.service")],
        ..Service::new(
            DECLARING,
            "The databases the configuration declares, and the roles that own them",
        )
        .running(&[
            &psql,
            "--no-psqlrc",
            "--quiet",
            "--set=ON_ERROR_STOP=1",
            "--dbname=postgres",
            "--file",
            DECLARED,
        ])
    }
    .wanted_by("multi-user.target")
}

#[cfg(test)]
mod tests {
    use super::{
        Client, Settings, access, client, clients, cluster, configuration, declared, sharing,
        take_away_what_the_package_brought,
    };

    /// The one machine of the project `project`, whose file is `machine`,
    /// assembled as `atomos validate` assembles it.
    fn one_of_a_project(project: &str, machine: &str) -> atomos_config::schema::Config {
        use atomos_config::project;
        let read = project::read(project::FILE, project)
            .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
        let entry = &read.machines[0];
        let file = project::machine(&entry.file(), machine)
            .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
        project::assemble_every(&read, project::FILE, vec![(entry, entry.file(), file)])
            .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)))
            .remove(0)
            .2
    }

    /// The settings where the configuration gives none.
    const DEFAULTS: Settings = Settings {
        share: Some(12),
        size: None,
        connections: 100,
        timeout: None,
        logged_after: None,
    };

    #[test]
    fn the_settings_are_written_as_postgresql_counts_them() {
        // Where nothing says: its share worked out where it starts, no
        // limit on a statement, none logged for being slow.
        let defaults = configuration(17, &DEFAULTS, false);
        for line in [
            "include '/run/postgresql/memory.conf'\n",
            "max_connections = 100\n",
            "statement_timeout = 0\n",
            "log_min_duration_statement = -1\n",
        ] {
            assert!(defaults.contains(line), "{line:?} in:\n{defaults}");
        }
        assert!(!defaults.contains("shared_buffers"), "{defaults}");
        // As written: a size, and the limits in milliseconds.
        let given = configuration(
            17,
            &Settings {
                share: None,
                size: Some(512 * 1024),
                connections: 40,
                timeout: Some(30_000),
                logged_after: Some(500),
            },
            false,
        );
        for line in [
            "shared_buffers = 524288kB\n",
            "max_connections = 40\n",
            "statement_timeout = 30000\n",
            "log_min_duration_statement = 500\n",
        ] {
            assert!(given.contains(line), "{line:?} in:\n{given}");
        }
        assert!(!given.contains("include"), "{given}");
        // The share, from what the kernel says the machine has.
        let script = sharing(12);
        assert!(
            script.contains(
                "$((pages * (page / 1024) * 12 / 100 / 8 * 8))kB\" > /run/postgresql/memory.conf"
            ),
            "{script}"
        );
    }

    #[test]
    fn the_server_listens_on_nothing_and_says_everything_to_the_journal() {
        let written = configuration(17, &DEFAULTS, false);
        for line in [
            "data_directory = '/var/lib/postgresql/17/main'\n",
            "listen_addresses = ''\n",
            "unix_socket_directories = '/run/postgresql'\n",
            "logging_collector = off\n",
            "jit = off\n",
        ] {
            assert!(written.contains(line), "{line:?} in:\n{written}");
        }
    }

    #[test]
    fn a_data_area_of_another_major_is_left_alone_and_none_is_made() {
        let script = cluster(17);
        assert!(script.contains("if [ \"$was\" != 17 ]"), "{script}");
        assert!(
            script.contains("--pgdata=/var/lib/postgresql/17/main --auth-local=peer"),
            "{script}"
        );
    }

    #[test]
    fn each_database_is_made_where_missing_and_closed_to_every_role() {
        let sql = declared(&["wiki", "shop"], &[]);
        for line in [
            "WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'wiki_owner')\\gexec\n",
            "SELECT format('CREATE DATABASE %I OWNER %I', 'shop', 'shop_owner')\n",
            "REVOKE ALL ON DATABASE \"wiki\" FROM PUBLIC;\n",
        ] {
            assert!(sql.contains(line), "{line:?} in:\n{sql}");
        }
        assert!(
            sql.lines()
                .filter(|line| !line.starts_with("--"))
                .all(|line| !line.to_ascii_uppercase().contains("DROP")),
            "nothing is ever dropped:\n{sql}"
        );
    }

    #[test]
    fn a_client_from_the_internet_is_let_in_from_everywhere() {
        // Q-336: the network the internet reaches into is everywhere, over
        // both families; a network of one's own is its range.
        let config = one_of_a_project(
            "name: gw\ndomain: example.org\nnetworks:\n  - name: uplink\n    internet: \
             exposed\n  - name: home\n    range: 192.168.1.0/24\n    vlan: 10\nmachines:\n  \
             - name: gw\n    instances: one\n",
            "vault:\n  unlock: passphrase\nnetworks:\n  - network: uplink\n  - network: \
             home\n    role: provider\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\npostgres:\n  \
             databases:\n    - name: notes\n  clients:\n    - name: reporting\n      \
             reachable_from: [home, uplink]\n      databases:\n        - database: notes\n",
        );
        let block = config.postgres.as_ref().expect("a postgres block");
        assert_eq!(
            clients(&config, &block.value),
            "reporting\tnotes\tread\t192.168.1.0/24,0.0.0.0/0,::/0"
        );
    }

    #[test]
    fn a_client_over_a_network_is_let_in_by_its_certificate_alone() {
        // Q-264: TLS 1.3 alone, the keyring's certificate and the clients'
        // authority, and a line for each range of each client's -- for the
        // databases it uses, by `cert`. No password, nothing else.
        let lines = "reporting\tnotes\tread\t192.168.10.0/24,10.9.0.0/24\n\
                     reporting\tshop\twrite\t192.168.10.0/24,10.9.0.0/24\n\
                     billing\tshop\tread\t10.9.0.0/24";
        let clients: Vec<Client<'_>> = lines.lines().filter_map(client).collect();
        assert_eq!(clients.len(), 3);
        let file = access(&clients);
        for line in [
            "local\tall\tall\tpeer\n",
            "hostssl\t\"notes\",\"shop\"\t\"reporting\"\t192.168.10.0/24\tcert\n",
            "hostssl\t\"notes\",\"shop\"\t\"reporting\"\t10.9.0.0/24\tcert\n",
            "hostssl\t\"shop\"\t\"billing\"\t10.9.0.0/24\tcert\n",
        ] {
            assert!(file.contains(line), "{line:?} in:\n{file}");
        }
        let methods: Vec<&str> = file
            .lines()
            .filter(|line| !line.starts_with('#') && !line.is_empty())
            .filter_map(|line| line.rsplit('\t').next())
            .collect();
        assert!(
            methods
                .iter()
                .all(|method| ["peer", "cert"].contains(method)),
            "{file}"
        );
        // Without a client, the socket alone.
        assert!(!access(&[]).contains("hostssl"));
        let written = configuration(17, &DEFAULTS, true);
        for line in [
            "listen_addresses = '*'\n",
            "port = 5432\n",
            "ssl = on\n",
            "ssl_min_protocol_version = 'TLSv1.3'\n",
            "ssl_ecdh_curve = 'secp384r1'\n",
            "ssl_cert_file = '/run/credentials/atomos-postgresql.service/server.pem'\n",
            "ssl_key_file = '/run/credentials/atomos-postgresql.service/server.key'\n",
            "ssl_ca_file = '/run/credentials/atomos-postgresql.service/clients.pem'\n",
        ] {
            assert!(written.contains(line), "{line:?} in:\n{written}");
        }
        assert!(!written.contains("ssl = off"), "{written}");
        // Each client's role logs in, and is given what it uses: a writer
        // the owner's membership, a reader what the owner makes.
        let sql = declared(&["notes", "shop"], &clients);
        for line in [
            "-- reporting, a client over a network, reading notes.\n",
            "SELECT format('CREATE ROLE %I LOGIN', 'reporting')\n",
            "GRANT \"shop_owner\" TO \"reporting\";\n",
            "GRANT SELECT ON ALL TABLES IN SCHEMA public TO \"billing\";\n",
        ] {
            assert!(sql.contains(line), "{line:?} in:\n{sql}");
        }
    }

    #[test]
    fn what_the_package_made_in_the_sandbox_is_taken_out_and_nothing_else() {
        let mut image = atomos_modulekit::rootfs::Rootfs::new();
        for path in [
            "/etc/postgresql/17/main/postgresql.conf",
            "/var/lib/postgresql/17/main/PG_VERSION",
            "/var/log/postgresql/postgresql-17-main.log",
            "/etc/postgresql-common/createcluster.conf",
            "/var/lib/postgresql/.psql_history",
        ] {
            image.write(path, b"made", 0o644).expect("written");
        }
        take_away_what_the_package_brought(&mut image, 17).expect("taken out");
        for gone in [
            "/etc/postgresql/17",
            "/var/lib/postgresql/17",
            "/var/log/postgresql",
        ] {
            assert!(!image.exists(gone), "{gone} is still there");
        }
        for kept in [
            "/etc/postgresql-common/createcluster.conf",
            "/var/lib/postgresql/.psql_history",
        ] {
            assert!(image.exists(kept), "{kept} was taken out");
        }
        // Taken out of an image that has none of it: nothing to do.
        take_away_what_the_package_brought(&mut image, 17).expect("nothing to take");
    }

    #[test]
    fn a_size_the_planner_writes_is_the_size_the_module_reads() {
        use atomos_modulekit::module::Module as _;

        let config = atomos_config::project::alone(
            "gw.atomos.yaml",
            "gw",
            "postgres:\n  memory: 512MiB\n  databases:\n    - name: notes\n",
        )
        .expect("a configuration");
        let steps = super::Postgres
            .steps(&config, &atomos_modulekit::material::Generated::default())
            .expect("planned");
        let step = steps
            .iter()
            .find(|step| step.inputs.contains_key(super::MEMORY))
            .expect("the server's step");
        assert_eq!(step.inputs[super::MEMORY], "size 524288");
        let settings = Settings::of(step).expect("read back");
        assert_eq!((settings.share, settings.size), (None, Some(524_288)));
    }
}
