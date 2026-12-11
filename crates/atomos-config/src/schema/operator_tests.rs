// SPDX-License-Identifier: Apache-2.0

//! The operator's own tests (Q-147, Q-186): a list of typed kinds, each a
//! claim the image carries beside the ones its configuration implies, asked
//! once and never again until it holds.
//!
//! An entry says its kind by the key it writes, and what it is asked of by
//! that key's value (Q-254): `file: /srv/backup/last`, `unit: wiki.service`,
//! `command: [/usr/lib/office/check, --quick]` -- run on the machine with no
//! shell. `not` turns any kind round, and `timeout` is a command's or a
//! page's time limit. A kind asked from outside -- `port`, `route`, `ping`,
//! `resolves`, `http`, `tls`, `ntp`, `dhcp`, `exposed`, `encrypted`, `audit`
//! -- says the network the prober asks it from in `from`.
//! What is measured, and the data's kinds, follow the plan
//! ([`docs/planning/tests.md`](../../../../docs/planning/tests.md)).

use serde::Deserialize;
use serde_saphyr::Spanned;

use super::at;
use super::firewall::{Protocol, parse_port};
use super::units::{Duration, Program, Size};
use crate::error::{Error, Location};

/// How long a command or a page is given where its test says nothing: ten
/// seconds.
pub const TIMEOUT: u32 = 10;

/// The status a page is to be answered with where its test says nothing.
pub const STATUS: u16 = 200;

/// The longest a test may take: ten minutes, past which it is no test but a
/// run of its own.
const LONGEST: u32 = 600;

/// One test.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Test {
    /// What it is called: its claim is `tests:<name>`.
    pub name: Spanned<String>,

    /// A program and its arguments, run on the machine with no shell: the
    /// test holds where it ends with 0.
    #[serde(default)]
    pub command: Option<Spanned<Program>>,
    /// A file that is there -- holding `contains`, where it says.
    #[serde(default)]
    pub file: Option<Spanned<String>>,
    /// A directory that is there.
    #[serde(default)]
    pub directory: Option<Spanned<String>>,
    /// A path something is mounted on.
    #[serde(default)]
    pub mount: Option<Spanned<String>>,
    /// A unit that is active.
    #[serde(default)]
    pub unit: Option<Spanned<String>>,
    /// A process running, by the name the kernel gives it (`comm`).
    #[serde(default)]
    pub process: Option<Spanned<String>>,
    /// A kernel setting, by its `sysctl` name, holding `value`.
    #[serde(default)]
    pub sysctl: Option<Spanned<String>>,
    /// A kernel module that is loaded.
    #[serde(default)]
    pub kernel: Option<Spanned<String>>,
    /// An account the machine knows.
    #[serde(default)]
    pub user: Option<Spanned<String>>,
    /// A group the machine knows (Q-254).
    #[serde(default)]
    pub group: Option<Spanned<String>>,
    /// A package of Debian's installed -- of a `version` beginning so,
    /// where it says (Q-254).
    #[serde(default)]
    pub package: Option<Spanned<String>>,
    /// A path that is a symbolic link to `target` (Q-254).
    #[serde(default)]
    pub link: Option<Spanned<String>>,
    /// A port something on the machine listens on, `tcp/22` -- asked of the
    /// machine itself, whatever the firewall lets through (Q-254).
    #[serde(default)]
    pub listening: Option<Spanned<String>>,
    /// Memory the machine has available, at least (Q-256): a size, `256MiB`.
    #[serde(default)]
    pub memory: Option<Spanned<Size>>,
    /// A path on a filesystem with `free` space on it, at least (Q-256).
    #[serde(default)]
    pub disk: Option<Spanned<String>>,
    /// A port of the machine's that answers, `tcp/22`, asked from `from` --
    /// or, beside `route`, the port a route is asked on.
    #[serde(default)]
    pub port: Option<Spanned<String>>,
    /// A network that what is sent from `from` reaches, through the machine.
    #[serde(default)]
    pub route: Option<Spanned<String>>,
    /// A network a host on which answers an echo sent from `from`, through
    /// the machine.
    #[serde(default)]
    pub ping: Option<Spanned<String>>,
    /// A name the machine's resolver answers with an address, asked from
    /// `from` at its address on `network`.
    #[serde(default)]
    pub resolves: Option<Spanned<String>>,
    /// A page, by its URL, that the machine answers with `status` -- holding
    /// `contains`, where it says -- asked from `from` at its address on `network`.
    #[serde(default)]
    pub http: Option<Spanned<String>>,
    /// A name the machine serves a certificate for that the world or the
    /// instance trusts -- on 443, or on the port after a colon -- asked
    /// from `from` at its address on `network`.
    #[serde(default)]
    pub tls: Option<Spanned<String>>,
    /// The network at whose address of the machine its clock answers a
    /// time request sent from `from`.
    #[serde(default)]
    pub ntp: Option<Spanned<String>>,
    /// Where an address the machine hands a client on `from` is: a run of
    /// addresses, `192.168.10.100-192.168.10.200`, as a network's `dhcp` is
    /// written, or `any`. Its former spelling, a network's range,
    /// `192.168.10.0/24`, is read as the run it spans (Q-331).
    #[serde(default)]
    pub dhcp: Option<Spanned<String>>,
    /// The ports that answer at the machine's address on `network`, asked from
    /// `from` -- of every TCP port, and the UDP ones a scanner can tell --
    /// and no others: `[tcp/443]`, or `[]` for none.
    #[serde(default)]
    pub exposed: Option<Spanned<Vec<Spanned<String>>>>,
    /// A TCP port that speaks TLS, `tcp/443`, asked from `from` at `network`.
    #[serde(default)]
    pub encrypted: Option<Spanned<String>>,
    /// What an auditor finds nothing weak in, asked from `from` at `network`:
    /// `ssh`, the SSH server, or a TLS server by its name, on 443.
    #[serde(default)]
    pub audit: Option<Spanned<String>>,
    /// A TCP port of the machine's that answers `within` a time, asked from
    /// `from` at its address on `network` (Q-256): the time a connection takes
    /// to be made, the middle of five.
    #[serde(default)]
    pub latency: Option<Spanned<String>>,
    /// A query of the machine's PostgreSQL, run as its superuser in
    /// `database`: the test holds where it answers true -- or, with
    /// `contains`, where what it answers holds that.
    #[serde(default)]
    pub postgres: Option<Spanned<String>>,

    /// What a `file`, a page or a query's answer holds: a line, or a part of
    /// one.
    #[serde(default)]
    pub contains: Option<Spanned<String>>,
    /// What a `sysctl` is set to.
    #[serde(default)]
    pub value: Option<Spanned<String>>,
    /// What a `package`'s version begins with.
    #[serde(default)]
    pub version: Option<Spanned<String>>,
    /// Where a `link` points, as it is written.
    #[serde(default)]
    pub target: Option<Spanned<String>>,
    /// How much a `disk` has free, at least: a size, `1GiB`.
    #[serde(default)]
    pub free: Option<Spanned<Size>>,
    /// How long a `latency` takes at most: a duration, `5ms`.
    #[serde(default)]
    pub within: Option<Spanned<Duration>>,
    /// The database a `postgres` query runs in: one `postgres.databases`
    /// declares, or `postgres`, the server's own.
    #[serde(default)]
    pub database: Option<Spanned<String>>,
    /// The network a kind asked from outside is asked from: where the prober
    /// stands.
    #[serde(default)]
    pub from: Option<Spanned<String>>,
    /// In a project's tests, the machine of the project that asks it of
    /// another (round 15): never in a machine's own file. Its former
    /// spelling is `from` naming the machine (Q-331).
    #[serde(default)]
    pub machine: Option<Spanned<String>>,
    /// The network whose address of the machine a `port`, a name or a page
    /// is asked at: `from`, where it names none.
    #[serde(default)]
    pub network: Option<Spanned<String>>,
    /// An address a name `resolves` to, among those it is answered with.
    #[serde(default)]
    pub address: Option<Spanned<String>>,
    /// Whether the answer to a name `resolves` is to be authenticated: the
    /// resolver checked its signatures (DNSSEC) and says so.
    #[serde(default)]
    pub dnssec: Option<Spanned<bool>>,
    /// The status a page is answered with: 200 unless written.
    #[serde(default)]
    pub status: Option<Spanned<u16>>,
    /// Whether the claim holds: `false` turns the kind round -- the file not
    /// there, the unit not active. Unwritten, it holds.
    #[serde(default)]
    pub holds: Option<Spanned<bool>>,
    /// The former spelling of `holds` (Q-337): `not: true` is read as
    /// `holds: false`, `not: false` as `holds: true`.
    #[serde(default)]
    pub not: Option<Spanned<bool>>,
    /// A command's or a page's time limit: `30s`, `2min`.
    #[serde(default)]
    pub timeout: Option<Spanned<Duration>>,
    /// In a project's tests, the machine of the project it is a test of
    /// (round 15): never in a machine's own file, whose tests are its own.
    #[serde(default)]
    pub on: Option<Spanned<String>>,
}

/// What a test is, by the kind its entry writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind<'a> {
    /// `command`.
    Command(&'a Spanned<Program>),
    /// `file`, and what it holds.
    File(&'a Spanned<String>, Option<&'a Spanned<String>>),
    /// `directory`.
    Directory(&'a Spanned<String>),
    /// `mount`.
    Mount(&'a Spanned<String>),
    /// `unit`.
    Unit(&'a Spanned<String>),
    /// `process`.
    Process(&'a Spanned<String>),
    /// `sysctl`, and the value it holds -- which the check requires.
    Sysctl(&'a Spanned<String>, Option<&'a Spanned<String>>),
    /// `kernel`.
    Kernel(&'a Spanned<String>),
    /// `user`.
    User(&'a Spanned<String>),
    /// `group`.
    Group(&'a Spanned<String>),
    /// `package`, and the version it begins with.
    Package(&'a Spanned<String>, Option<&'a Spanned<String>>),
    /// `link`, and where it points -- which the check requires.
    Link(&'a Spanned<String>, Option<&'a Spanned<String>>),
    /// `listening`.
    Listening(&'a Spanned<String>),
    /// `memory`.
    Memory(&'a Spanned<Size>),
    /// `disk`, and how much it has free -- which the check requires.
    Disk(&'a Spanned<String>, Option<&'a Spanned<Size>>),
    /// `port`, asked from outside.
    Port(&'a Spanned<String>),
    /// `route`, and the port it is asked on, where it names one.
    Route(&'a Spanned<String>, Option<&'a Spanned<String>>),
    /// `ping`.
    Ping(&'a Spanned<String>),
    /// `resolves`.
    Resolves(&'a Spanned<String>),
    /// `http`, and what the page holds.
    Http(&'a Spanned<String>, Option<&'a Spanned<String>>),
    /// `tls`.
    Tls(&'a Spanned<String>),
    /// `ntp`.
    Ntp(&'a Spanned<String>),
    /// `dhcp`.
    Dhcp(&'a Spanned<String>),
    /// `exposed`.
    Exposed(&'a Spanned<Vec<Spanned<String>>>),
    /// `encrypted`.
    Encrypted(&'a Spanned<String>),
    /// `audit`.
    Audit(&'a Spanned<String>),
    /// `latency`, and how long it takes at most -- which the check requires.
    Latency(&'a Spanned<String>, Option<&'a Spanned<Duration>>),
    /// `postgres`, and what its answer holds.
    Postgres(&'a Spanned<String>, Option<&'a Spanned<String>>),
}

impl Kind<'_> {
    /// Where it is asked from outside, by the prober from a network: the
    /// key it is written under, and where.
    #[must_use]
    pub fn from_outside(self) -> Option<(&'static str, Location)> {
        match self {
            Self::Port(port) => Some(("port", at(port))),
            Self::Route(to, _) => Some(("route", at(to))),
            Self::Ping(to) => Some(("ping", at(to))),
            Self::Resolves(name) => Some(("resolves", at(name))),
            Self::Http(url, _) => Some(("http", at(url))),
            Self::Tls(site) => Some(("tls", at(site))),
            Self::Ntp(network) => Some(("ntp", at(network))),
            Self::Dhcp(within) => Some(("dhcp", at(within))),
            Self::Exposed(ports) => Some(("exposed", at(ports))),
            Self::Encrypted(port) => Some(("encrypted", at(port))),
            Self::Audit(target) => Some(("audit", at(target))),
            Self::Latency(port, _) => Some(("latency", at(port))),
            Self::Command(_)
            | Self::File(..)
            | Self::Directory(_)
            | Self::Mount(_)
            | Self::Unit(_)
            | Self::Process(_)
            | Self::Sysctl(..)
            | Self::Kernel(_)
            | Self::User(_)
            | Self::Group(_)
            | Self::Package(..)
            | Self::Link(..)
            | Self::Listening(_)
            | Self::Memory(_)
            | Self::Disk(..)
            | Self::Postgres(..) => None,
        }
    }
}

impl Test {
    /// Where each thing it writes is written: what a project's test, handed
    /// to its machine, is said of in the project file.
    #[must_use]
    pub fn spans(&self) -> Vec<Location> {
        let texts = [
            &self.file,
            &self.directory,
            &self.mount,
            &self.unit,
            &self.process,
            &self.sysctl,
            &self.kernel,
            &self.user,
            &self.group,
            &self.package,
            &self.link,
            &self.listening,
            &self.disk,
            &self.version,
            &self.target,
            &self.port,
            &self.route,
            &self.ping,
            &self.resolves,
            &self.http,
            &self.tls,
            &self.ntp,
            &self.dhcp,
            &self.encrypted,
            &self.audit,
            &self.latency,
            &self.postgres,
            &self.contains,
            &self.value,
            &self.database,
            &self.from,
            &self.network,
            &self.address,
            &self.on,
            &self.machine,
        ];
        let mut spans: Vec<Location> = std::iter::once(at(&self.name))
            .chain(texts.into_iter().flatten().map(at))
            .collect();
        spans.extend(self.command.as_ref().map(at));
        spans.extend(self.memory.as_ref().map(at));
        spans.extend(self.free.as_ref().map(at));
        spans.extend(self.within.as_ref().map(at));
        spans.extend(self.exposed.as_ref().map(at));
        spans.extend(self.dnssec.as_ref().map(at));
        spans.extend(self.status.as_ref().map(at));
        spans.extend(self.holds.as_ref().map(at));
        spans.extend(self.timeout.as_ref().map(at));
        spans
    }

    /// Its kind, where it writes exactly one -- which the check holds it to.
    #[must_use]
    pub fn kind(&self) -> Option<Kind<'_>> {
        let mut kinds = self.kinds().into_iter().flatten();
        let one = kinds.next()?;
        kinds.next().is_none().then_some(one)
    }

    /// Every kind it writes: a `port` beside a `route` is the route's.
    fn kinds(&self) -> [Option<Kind<'_>>; 28] {
        [
            self.command.as_ref().map(Kind::Command),
            self.file
                .as_ref()
                .map(|file| Kind::File(file, self.contains.as_ref())),
            self.directory.as_ref().map(Kind::Directory),
            self.mount.as_ref().map(Kind::Mount),
            self.unit.as_ref().map(Kind::Unit),
            self.process.as_ref().map(Kind::Process),
            self.sysctl
                .as_ref()
                .map(|key| Kind::Sysctl(key, self.value.as_ref())),
            self.kernel.as_ref().map(Kind::Kernel),
            self.user.as_ref().map(Kind::User),
            self.group.as_ref().map(Kind::Group),
            self.package
                .as_ref()
                .map(|package| Kind::Package(package, self.version.as_ref())),
            self.link
                .as_ref()
                .map(|link| Kind::Link(link, self.target.as_ref())),
            self.listening.as_ref().map(Kind::Listening),
            self.memory.as_ref().map(Kind::Memory),
            self.disk
                .as_ref()
                .map(|disk| Kind::Disk(disk, self.free.as_ref())),
            self.port
                .as_ref()
                .filter(|_| self.route.is_none())
                .map(Kind::Port),
            self.route
                .as_ref()
                .map(|to| Kind::Route(to, self.port.as_ref())),
            self.ping.as_ref().map(Kind::Ping),
            self.resolves.as_ref().map(Kind::Resolves),
            self.http
                .as_ref()
                .map(|url| Kind::Http(url, self.contains.as_ref())),
            self.tls.as_ref().map(Kind::Tls),
            self.ntp.as_ref().map(Kind::Ntp),
            self.dhcp.as_ref().map(Kind::Dhcp),
            self.exposed.as_ref().map(Kind::Exposed),
            self.encrypted.as_ref().map(Kind::Encrypted),
            self.audit.as_ref().map(Kind::Audit),
            self.latency
                .as_ref()
                .map(|port| Kind::Latency(port, self.within.as_ref())),
            self.postgres
                .as_ref()
                .map(|query| Kind::Postgres(query, self.contains.as_ref())),
        ]
    }

    /// The status a page is to be answered with.
    #[must_use]
    pub fn status_or_default(&self) -> u16 {
        self.status.as_ref().map_or(STATUS, |status| status.value)
    }

    /// The network it is asked at, where it is asked from outside: `network`, or
    /// `from`.
    #[must_use]
    pub fn asked_at(&self) -> Option<&Spanned<String>> {
        self.network.as_ref().or(self.from.as_ref())
    }

    /// Whether the answer to a name is to be authenticated.
    #[must_use]
    pub fn authenticated(&self) -> bool {
        self.dnssec.as_ref().is_some_and(|dnssec| dnssec.value)
    }

    /// Whether it is turned round: `holds: false`.
    #[must_use]
    pub fn negated(&self) -> bool {
        self.holds.as_ref().is_some_and(|holds| !holds.value)
    }

    /// Its time limit, in seconds.
    #[must_use]
    pub fn timeout_seconds(&self) -> u32 {
        self.timeout
            .as_ref()
            .and_then(|timeout| u32::try_from(timeout.value.seconds()).ok())
            .unwrap_or(TIMEOUT)
    }
}

/// Check the block: each test named once, with one kind and what that kind
/// takes and nothing another does.
///
/// # Errors
///
/// Returns the first [`Error::Invalid`] found.
pub(super) fn validate(path: &str, tests: &[Test]) -> Result<(), Error> {
    let names: Vec<Spanned<String>> = tests.iter().map(|test| test.name.clone()).collect();
    super::once(path, &names, "tests.name", "test name")?;
    for test in tests {
        if let Some(machine) = &test.machine {
            return Err(invalid(
                path,
                at(machine),
                "tests.machine",
                "a machine that asks, in a machine's own test",
                "no `machine`: a machine's tests are its own, asked on it or from a network",
                format!("{:?}", machine.value),
                "`machine` says which machine asks a project's test of another, in the project \
                 file",
            ));
        }
        one(path, test)?;
    }
    Ok(())
}

/// A project's test asked by one of its machines (round 15), `machine` naming
/// it: a test on its own terms, of a kind the machine asks as any client
/// does -- a port over TCP of the machine `on` names, a site's certificate, a
/// page over TLS, a name -- by the name its resolver answers. Whether `machine`
/// and `on` are the project's machines, the project says.
///
/// # Errors
///
/// The first [`Error::Invalid`] found.
pub(crate) fn validate_asked(path: &str, test: &Test) -> Result<(), Error> {
    one(
        path,
        &Test {
            on: None,
            ..test.clone()
        },
    )?;
    let from = test
        .machine
        .as_ref()
        .map_or_else(String::new, |machine| machine.value.clone());
    let refused = |location, field, (problem, expected): (&str, &str), found, remedy| {
        Err(invalid(
            path, location, field, problem, expected, found, remedy,
        ))
    };
    for (field, location) in [
        ("tests.from", test.from.as_ref().map(at)),
        ("tests.network", test.network.as_ref().map(at)),
        ("tests.dnssec", test.dnssec.as_ref().map(at)),
    ] {
        if let Some(location) = location {
            return refused(
                location,
                field,
                (
                    "a field of a test the prober asks, in one a machine asks",
                    "no from, no network and no dnssec: a machine asks by the name its resolver \
                     answers",
                ),
                format!("{field} beside machine: {from}"),
                "take it out, or ask the test from a network",
            );
        }
    }
    match test.kind() {
        Some(Kind::Port(port)) => match (&test.on, parse_port(&port.value)) {
            (None, _) => refused(
                at(port),
                "tests.on",
                ("a port of no machine", "`on`, the machine whose port it is"),
                format!("port: {} asked by {from}", port.value),
                "name the machine asked with `on`",
            ),
            (Some(_), Some(asked)) if asked.protocol == Protocol::Udp => refused(
                at(port),
                "tests.port",
                (
                    "a port over UDP asked from a machine",
                    "a port over TCP: tcp/443",
                ),
                format!("{:?}", port.value),
                "what answers over UDP is the prober's to ask: ask it from a network",
            ),
            _ => Ok(()),
        },
        Some(Kind::Tls(named) | Kind::Resolves(named)) => named_itself(path, test, named),
        Some(Kind::Http(url, _)) => {
            named_itself(path, test, url)?;
            if url.value.starts_with("https://") {
                return Ok(());
            }
            refused(
                at(url),
                "tests.http",
                (
                    "a page in the clear asked from a machine",
                    "a page over TLS: https://",
                ),
                format!("{:?}", url.value),
                "a machine asks a page over TLS, with its certificate checked; a page in the \
                 clear is the prober's to ask: ask it from a network",
            )
        }
        Some(kind) => {
            let (key, location) = kind.from_outside().unwrap_or(("command", at(&test.name)));
            refused(
                location,
                "tests.machine",
                (
                    "a kind a machine does not ask of another",
                    "port, tls, http or resolves from a machine; every other kind from a \
                     network, or on the machine",
                ),
                format!("{key} asked by {from}"),
                "ask it from a network, by the prober, or write it on the machine it is of",
            )
        }
        None => Ok(()),
    }
}

/// A kind that names what it asks, with no `on` beside it.
fn named_itself(path: &str, test: &Test, named: &Spanned<String>) -> Result<(), Error> {
    let Some(on) = &test.on else {
        return Ok(());
    };
    Err(invalid(
        path,
        at(on),
        "tests.on",
        "a machine named beside a kind that names what it asks",
        "no `on`: the site, the page or the name says what is asked",
        format!("on: {} beside {:?}", on.value, named.value),
        "take `on` out",
    ))
}

/// One test, on its own terms.
fn one(path: &str, test: &Test) -> Result<(), Error> {
    super::units::named(
        path,
        "tests.name",
        &test.name,
        super::units::NAME,
        "is its claim's, tests:<name>, in every report the test is in",
    )?;
    let written = test.kinds().into_iter().flatten().count();
    if written != 1 {
        return Err(invalid(
            path,
            at(&test.name),
            "tests",
            if written == 0 {
                "a test that says no kind"
            } else {
                "a test that says more than one kind"
            },
            "one of command, file, directory, mount, unit, process, sysctl, kernel, user, group, \
             package, link, listening, memory, disk, port, route, ping, resolves, http, tls, ntp, \
             dhcp, exposed, encrypted, audit, latency, postgres",
            format!("{written} kinds"),
            "write one kind a test, and a test of its own for each other",
        ));
    }
    beside(path, test)?;
    if let Some(on) = &test.on {
        return Err(invalid(
            path,
            at(on),
            "tests.on",
            "a machine named in a machine's own test",
            "no `on`: a machine's tests are its own",
            format!("{:?}", on.value),
            "`on` says which machine a project's test is of, in the project file",
        ));
    }
    match test.kind() {
        Some(
            Kind::File(where_, _)
            | Kind::Directory(where_)
            | Kind::Mount(where_)
            | Kind::Link(where_, _)
            | Kind::Disk(where_, _),
        ) => absolute(path, where_, field_of(test)),
        Some(
            kind @ (Kind::Unit(_)
            | Kind::Process(_)
            | Kind::Sysctl(..)
            | Kind::Kernel(_)
            | Kind::User(_)
            | Kind::Group(_)
            | Kind::Package(..)),
        ) => worded(path, kind),
        Some(Kind::Listening(port)) => a_port_of(path, port, "tests.listening"),
        Some(Kind::Port(port)) => a_port(path, port),
        Some(Kind::Route(to, port)) => {
            if let Some(port) = port {
                a_port(path, port)?;
            }
            elsewhere(path, test, to, "tests.route")
        }
        Some(Kind::Ping(to)) => elsewhere(path, test, to, "tests.ping"),
        Some(Kind::Resolves(name)) => a_name(path, name),
        Some(Kind::Http(url, _)) => a_page(path, url),
        Some(Kind::Tls(site)) => a_site(path, site),
        Some(Kind::Dhcp(within)) => a_range(path, within),
        Some(Kind::Exposed(ports)) => exposed(path, test, ports),
        Some(Kind::Encrypted(port)) => encrypted(path, port),
        Some(Kind::Latency(port, _)) => latent(path, port),
        Some(Kind::Audit(target)) => audited(path, target),
        Some(Kind::Postgres(query, _)) => queried(path, test, query),
        // A clock's network, which the file as a whole is held to declaring;
        // and memory, a size, which is more than nothing as it is read.
        Some(Kind::Command(_) | Kind::Ntp(_) | Kind::Memory(_)) | None => Ok(()),
    }
}

/// A kind that names something by a word: a unit, a process, a setting, a
/// module, an account, a group or a package -- each written as it is named.
fn worded(path: &str, kind: Kind<'_>) -> Result<(), Error> {
    match kind {
        Kind::Unit(unit) => word(
            path,
            unit,
            ("tests.unit", "a unit's name: wiki.service, backup.timer"),
            |unit| unit.contains('.') && !unit.starts_with('.'),
        ),
        Kind::Process(process) => word(
            path,
            process,
            (
                "tests.process",
                "the name the kernel gives it, 15 characters at most",
            ),
            |process| process.len() <= 15,
        ),
        Kind::Sysctl(key, _) => word(
            path,
            key,
            ("tests.sysctl", "a sysctl name: net.ipv4.ip_forward"),
            |key| key.contains('.') && !key.contains(".."),
        ),
        Kind::Kernel(module) => word(
            path,
            module,
            ("tests.kernel", "a module's name: wireguard, br_netfilter"),
            |module| !module.contains('.'),
        ),
        Kind::User(account) => word(
            path,
            account,
            ("tests.user", "an account's name: ada, www-data"),
            |account| account.len() <= 32,
        ),
        Kind::Group(group) => word(
            path,
            group,
            ("tests.group", "a group's name: sudo, www-data"),
            |group| group.len() <= 32,
        ),
        Kind::Package(package, _) => word(
            path,
            package,
            ("tests.package", "a package's name: openssh-server, libc6"),
            |package| {
                package.len() >= 2
                    && package.starts_with(|first: char| first.is_ascii_alphanumeric())
                    && package.bytes().all(|byte| {
                        byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"+-.".contains(&byte)
                    })
            },
        ),
        _ => Ok(()),
    }
}

/// Whether `value` is a name DNS has: labels of letters, digits and hyphens,
/// apart by dots, a dot at its end or none.
fn named(value: &str) -> bool {
    let value = value.strip_suffix('.').unwrap_or(value);
    !value.is_empty()
        && value.len() <= 253
        && value.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
}

/// A site whose certificate a test asks for: a name, and a port after a
/// colon where it is not 443.
fn a_site(path: &str, site: &Spanned<String>) -> Result<(), Error> {
    let (name, port) = site.value.rsplit_once(':').unwrap_or((&site.value, "443"));
    if named(name) && port.parse::<u16>().is_ok_and(|port| port > 0) {
        return Ok(());
    }
    Err(invalid(
        path,
        at(site),
        "tests.tls",
        "not a site a certificate is asked for",
        "a name, and a port after a colon where it is not 443: wiki.example.org:8443",
        format!("{:?}", site.value),
        "write the name the certificate is to be for",
    ))
}

/// Where an address a client is handed is to be: `any`, or a run of
/// addresses, the first not after the second -- read by the reader a
/// network's `dhcp` is read by.
fn a_range(path: &str, within: &Spanned<String>) -> Result<(), Error> {
    let value = within.value.as_str();
    if value == "any" || super::networks::parse_range(value).is_some() {
        return Ok(());
    }
    Err(invalid(
        path,
        at(within),
        "tests.dhcp",
        "not where an address is handed out",
        "any, or a run of addresses, first and last: 192.168.10.100-192.168.10.200",
        format!("{value:?}"),
        "write where the address a client is handed is to be",
    ))
}

/// The run of addresses a network's range spans, first and last, as `dhcp`
/// writes it: `192.168.10.0/24` is `192.168.10.0-192.168.10.255`, any host
/// bit of what is written cleared. None for what is not a range.
fn spanned_by(range: &str) -> Option<String> {
    let (octets, prefix) = super::networks::parse_cidr(range)?;
    let mask = super::networks::mask(prefix);
    let first = u32::from_be_bytes(octets) & mask;
    let last = first | !mask;
    Some(format!(
        "{}-{}",
        std::net::Ipv4Addr::from(first),
        std::net::Ipv4Addr::from(last)
    ))
}

impl super::former::Spelled for Test {
    fn read_former_spellings(
        &mut self,
        path: &str,
        translated: &mut Vec<super::former::Translated>,
    ) -> Result<(), Error> {
        // A test's `dhcp` named a network by its range as well as a run
        // (Q-331): one field, one type -- the range is read as its run.
        let former = self.dhcp.as_ref().and_then(|within| {
            let run = spanned_by(&within.value)?;
            Some(Spanned::new(
                Ranged {
                    written: within.value.clone(),
                    run,
                },
                within.referenced,
                within.defined,
            ))
        });
        if former.is_some() {
            self.dhcp = None;
        }
        super::former::read_as_successor(
            path,
            ("tests.dhcp", former),
            ("tests.dhcp", &mut self.dhcp),
            |range| range.run.clone(),
            translated,
        )?;
        // A test was turned round by `not: true` (Q-337): what a claim is
        // asked is whether it holds, and the field says so.
        super::former::read_as_successor(
            path,
            ("tests.not", self.not.take()),
            ("tests.holds", &mut self.holds),
            |not| !not,
            translated,
        )
    }
}

/// A network's range a test's `dhcp` was written with, and the run it spans.
struct Ranged {
    /// As written: `192.168.10.0/24`.
    written: String,
    /// What it is read as: `192.168.10.0-192.168.10.255`.
    run: String,
}

impl super::former::Said for Ranged {
    fn said(&self) -> String {
        self.written.clone()
    }
}

/// A page a test asks for: `http://` or `https://`, a host, a port where it
/// is not the scheme's, and a path -- nothing a shell or a line would read
/// as more than that.
fn a_page(path: &str, url: &Spanned<String>) -> Result<(), Error> {
    let value = &url.value;
    let rest = value
        .strip_prefix("http://")
        .or_else(|| value.strip_prefix("https://"));
    let host = rest.map(|rest| &rest[..rest.find(['/', '?', '#']).unwrap_or(rest.len())]);
    let fine = host.is_some_and(|host| {
        let (name, port) = host.rsplit_once(':').unwrap_or((host, "80"));
        !name.is_empty()
            && name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b".-".contains(&byte))
            && port.parse::<u16>().is_ok_and(|port| port > 0)
    }) && !value
        .chars()
        .any(|character| character.is_control() || character.is_whitespace());
    if fine {
        return Ok(());
    }
    Err(invalid(
        path,
        at(url),
        "tests.http",
        "not a page a browser is asked for",
        "a URL: http:// or https://, a host, a port where it is not the scheme's, a path",
        format!("{value:?}"),
        "write it as a browser's address bar has it: https://wiki.example.org/health",
    ))
}

/// A name a resolver is asked for: labels of letters, digits and hyphens,
/// apart by dots, as DNS has them.
fn a_name(path: &str, name: &Spanned<String>) -> Result<(), Error> {
    if named(&name.value) {
        return Ok(());
    }
    Err(invalid(
        path,
        at(name),
        "tests.resolves",
        "not a name a resolver is asked for",
        "labels of letters, digits and hyphens, apart by dots: wiki.example.com",
        format!("{:?}", name.value),
        "write the name as a browser is given it, without a scheme or a path",
    ))
}

/// The ports a test says answer: each a port -- and, where none of them is
/// to, at least one.
fn exposed(path: &str, test: &Test, ports: &Spanned<Vec<Spanned<String>>>) -> Result<(), Error> {
    for port in &ports.value {
        a_port(path, port)?;
    }
    if ports.value.is_empty() && test.negated() {
        return Err(invalid(
            path,
            at(ports),
            "tests.exposed",
            "no port, turned round",
            "a port at least, where none of them is to answer",
            "exposed: [] beside not".to_owned(),
            "name the ports that are not to answer; that nothing answers is `exposed: []`",
        ));
    }
    Ok(())
}

/// A port a test says speaks TLS: one of TCP's.
fn encrypted(path: &str, port: &Spanned<String>) -> Result<(), Error> {
    a_port(path, port)?;
    if port.value.starts_with("tcp/") {
        return Ok(());
    }
    Err(invalid(
        path,
        at(port),
        "tests.encrypted",
        "a port TLS does not speak on",
        "a TCP port: tcp/443",
        format!("{:?}", port.value),
        "write the TCP port the service listens on",
    ))
}

/// A port a connection is timed to (Q-256): over TCP, where a connection is
/// made at all.
fn latent(path: &str, port: &Spanned<String>) -> Result<(), Error> {
    a_port_of(path, port, "tests.latency")?;
    if port.value.starts_with("tcp/") {
        return Ok(());
    }
    Err(invalid(
        path,
        at(port),
        "tests.latency",
        "a port no connection is made to",
        "a TCP port: tcp/22",
        format!("{:?}", port.value),
        "write the TCP port a connection is timed to",
    ))
}

/// A query, of no character a line would break on but a line's own end and
/// a tab, and the database it runs in, which it says.
fn queried(path: &str, test: &Test, query: &Spanned<String>) -> Result<(), Error> {
    let fine = !query.value.trim().is_empty()
        && !query
            .value
            .chars()
            .any(|character| character.is_control() && !matches!(character, '\n' | '\t'));
    if !fine {
        return Err(invalid(
            path,
            at(query),
            "tests.postgres",
            "not a query",
            "SQL, a line or several",
            format!("{:?}", query.value),
            "write the query as psql takes it",
        ));
    }
    if test.database.is_none() {
        return Err(invalid(
            path,
            at(query),
            "tests.database",
            "a query with no database to run in",
            "database beside postgres: a database the block declares, or postgres",
            "postgres without database".to_owned(),
            "name the database it asks",
        ));
    }
    Ok(())
}

/// What an auditor is asked of: `ssh`, or a TLS server by its name, and a
/// port after a colon where it is not 443, as `tls` writes it.
fn audited(path: &str, target: &Spanned<String>) -> Result<(), Error> {
    let (name, port) = target
        .value
        .rsplit_once(':')
        .unwrap_or((&target.value, "443"));
    if target.value == "ssh" || (named(name) && port.parse::<u16>().is_ok_and(|port| port > 0)) {
        return Ok(());
    }
    Err(invalid(
        path,
        at(target),
        "tests.audit",
        "nothing an auditor is asked of",
        "ssh, the SSH server, or a TLS server by its name, and a port after a colon where it \
         is not 443: gw.example.org:4460",
        format!("{:?}", target.value),
        "write ssh, or the name a TLS server is served for",
    ))
}

/// A port as a test writes it: `tcp/22`, `udp/53`.
fn a_port(path: &str, port: &Spanned<String>) -> Result<(), Error> {
    a_port_of(path, port, "tests.port")
}

/// The same, as `field` writes it.
fn a_port_of(path: &str, port: &Spanned<String>, field: &str) -> Result<(), Error> {
    if parse_port(&port.value).is_some() {
        return Ok(());
    }
    Err(invalid(
        path,
        at(port),
        field,
        "not a port",
        "a protocol and a number: tcp/22, udp/53",
        format!("{:?}", port.value),
        "write the protocol, a slash, and the port's number",
    ))
}

/// The network a route or an echo goes to: another than the one it is sent
/// from, which it would not cross the machine to reach.
fn elsewhere(path: &str, test: &Test, to: &Spanned<String>, field: &str) -> Result<(), Error> {
    if test.from.as_ref().is_none_or(|from| from.value != to.value) {
        return Ok(());
    }
    Err(invalid(
        path,
        at(to),
        field,
        "a network asked from itself",
        "a network other than the one in `from`: what crosses the machine to it",
        format!("{:?}", to.value),
        "name the network it is to reach; a port of the machine's is asked with `port`",
    ))
}

/// What a kind takes beside it, and nothing another kind does.
fn beside(path: &str, test: &Test) -> Result<(), Error> {
    let unwanted = [
        (
            "tests.contains",
            test.contains.as_ref().map(at),
            test.file.is_none() && test.http.is_none() && test.postgres.is_none(),
            "file, http or postgres",
        ),
        (
            "tests.database",
            test.database.as_ref().map(at),
            test.postgres.is_none(),
            "postgres",
        ),
        (
            "tests.value",
            test.value.as_ref().map(at),
            test.sysctl.is_none(),
            "sysctl",
        ),
        (
            "tests.timeout",
            test.timeout.as_ref().map(at),
            test.command.is_none() && test.http.is_none() && test.postgres.is_none(),
            "command, http or postgres",
        ),
        (
            "tests.status",
            test.status.as_ref().map(at),
            test.http.is_none(),
            "http",
        ),
        (
            "tests.address",
            test.address.as_ref().map(at),
            test.resolves.is_none(),
            "resolves",
        ),
        (
            "tests.dnssec",
            test.dnssec.as_ref().map(at),
            test.resolves.is_none(),
            "resolves",
        ),
    ];
    for (field, location, alone, kind) in unwanted {
        if let (Some(location), true) = (location, alone) {
            return Err(another_kind(path, location, field, kind));
        }
    }
    from_outside(path, test)?;
    if let Some(key) = &test.sysctl
        && test.value.is_none()
    {
        return Err(invalid(
            path,
            at(key),
            "tests.value",
            "a setting with no value to hold",
            "value beside sysctl: the value it is set to",
            "sysctl without value".to_owned(),
            "write the value, as `sysctl` prints it",
        ));
    }
    held_to(path, test)?;
    if let Some(timeout) = &test.timeout
        && !(1_000..=u64::from(LONGEST) * 1_000).contains(&timeout.value.milliseconds())
    {
        return Err(invalid(
            path,
            at(timeout),
            "tests.timeout",
            "not a time limit a test can have",
            "1s to 10min: 30s, 2min",
            format!("{:?}", timeout.value.to_string()),
            "a second at least, and ten minutes at most",
        ));
    }
    Ok(())
}

/// A kind with what it is held to beside it, and that beside it alone: a
/// `link` its `target`, a `disk` how much it has `free`, a `latency` how long
/// it takes `within` -- and a `package` the `version` it begins with, where
/// it says.
fn held_to(path: &str, test: &Test) -> Result<(), Error> {
    // And what holds them to it, beside them alone.
    let unwanted = [
        (
            "tests.version",
            test.version.as_ref().map(at),
            test.package.is_none(),
            "package",
        ),
        (
            "tests.target",
            test.target.as_ref().map(at),
            test.link.is_none(),
            "link",
        ),
        (
            "tests.free",
            test.free.as_ref().map(at),
            test.disk.is_none(),
            "disk",
        ),
        (
            "tests.within",
            test.within.as_ref().map(at),
            test.latency.is_none(),
            "latency",
        ),
    ];
    for (field, location, alone, kind) in unwanted {
        if let (Some(location), true) = (location, alone) {
            return Err(another_kind(path, location, field, kind));
        }
    }
    for (kind, missing, field, expected, found, remedy) in [
        (
            test.link.as_ref(),
            test.target.is_none(),
            "tests.target",
            "target beside link: where it points",
            "link without target",
            "write where it points, as `readlink` prints it",
        ),
        (
            test.disk.as_ref(),
            test.free.is_none(),
            "tests.free",
            "free beside disk: how much is to be free there at least",
            "disk without free",
            "write how much is to be free: 1GiB",
        ),
        (
            test.latency.as_ref(),
            test.within.is_none(),
            "tests.within",
            "within beside latency: how long it takes at most",
            "latency without within",
            "write how long a connection may take: 5ms",
        ),
    ] {
        if let (Some(kind), true) = (kind, missing) {
            return Err(invalid(
                path,
                at(kind),
                field,
                "a kind with nothing to hold it to",
                expected,
                found.to_owned(),
                remedy,
            ));
        }
    }
    Ok(())
}

/// What a kind asked from outside takes: the network it is asked from, an
/// address a name resolves to that is one, and a name to be authenticated
/// only where it is to resolve.
fn from_outside(path: &str, test: &Test) -> Result<(), Error> {
    let outside = test.kind().and_then(Kind::from_outside).is_none();
    // Where it is asked from: a network, or a machine of the project's.
    let (asker, asked_from) = match (&test.from, &test.machine) {
        (Some(from), _) => ("tests.from", Some(at(from))),
        (None, machine) => ("tests.machine", machine.as_ref().map(at)),
    };
    let asked_at = matches!(
        test.kind(),
        Some(
            Kind::Port(_)
                | Kind::Resolves(_)
                | Kind::Http(..)
                | Kind::Tls(_)
                | Kind::Exposed(_)
                | Kind::Encrypted(_)
                | Kind::Audit(_)
                | Kind::Latency(..)
        )
    );
    for (field, location, alone, kind) in [
        (asker, asked_from, outside, "a kind asked from outside"),
        (
            "tests.network",
            test.network.as_ref().map(at),
            !asked_at,
            "port, resolves, http, tls, exposed, encrypted, audit or latency",
        ),
    ] {
        if let (Some(location), true) = (location, alone) {
            return Err(another_kind(path, location, field, kind));
        }
    }
    if let Some((key, written)) = test.kind().and_then(Kind::from_outside)
        && asked_from.is_none()
    {
        return Err(invalid(
            path,
            written,
            "tests.from",
            "a test asked from outside, and from nowhere",
            &format!("from beside {key}: the network the prober asks it from"),
            format!("{key} without from"),
            "name the network it is asked from: what answers depends on where it is asked",
        ));
    }
    if let Some(address) = &test.address
        && address.value.parse::<std::net::Ipv4Addr>().is_err()
    {
        return Err(invalid(
            path,
            at(address),
            "tests.address",
            "not an address",
            "an IPv4 address: 192.0.2.10",
            format!("{:?}", address.value),
            "write the address the name is to be answered with",
        ));
    }
    if let Some(status) = &test.status
        && !(100..=599).contains(&status.value)
    {
        return Err(invalid(
            path,
            at(status),
            "tests.status",
            "not a status a page is answered with",
            "an HTTP status, 100 to 599: 200, 301, 404",
            status.value.to_string(),
            "write the status the server answers with",
        ));
    }
    if let Some(dnssec) = &test.dnssec
        && test.negated()
    {
        return Err(invalid(
            path,
            at(dnssec),
            "tests.dnssec",
            "a name asked to be authenticated and not to resolve",
            "dnssec beside a name that resolves; a forged name is asked with `not` alone",
            "dnssec beside not".to_owned(),
            "take dnssec out: a resolver that refuses a forged answer answers with no address",
        ));
    }
    Ok(())
}

/// A field written beside a kind that does not take it.
fn another_kind(path: &str, location: Location, field: &str, kind: &str) -> Error {
    invalid(
        path,
        location,
        field,
        "a field of another kind",
        &format!("{field} beside {kind}"),
        format!("{field} without {kind}"),
        "take it out, or write the kind it belongs to",
    )
}

/// A command: a program by its absolute path, and words no line breaks.
/// A path a file kind names: absolute, and no `..` in it.
fn absolute(path: &str, where_: &Spanned<String>, field: &str) -> Result<(), Error> {
    let value = &where_.value;
    if value.starts_with('/')
        && !value.split('/').any(|part| part == "..")
        && !value.chars().any(char::is_control)
    {
        return Ok(());
    }
    Err(invalid(
        path,
        at(where_),
        field,
        "not a path on the machine",
        "an absolute path, with no .. in it",
        format!("{value:?}"),
        "write the path as the machine has it, from /",
    ))
}

/// A word a kind names -- a unit, a process, a setting, a module, an account
/// -- of the characters those names have, and `fits` what that kind takes.
fn word(
    path: &str,
    written: &Spanned<String>,
    (field, expected): (&str, &str),
    fits: impl Fn(&str) -> bool,
) -> Result<(), Error> {
    let value = &written.value;
    let characters = !value.is_empty()
        && value.len() <= 255
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-@:".contains(&byte));
    if characters && fits(value) {
        return Ok(());
    }
    Err(invalid(
        path,
        at(written),
        field,
        "not a name of that kind",
        expected,
        format!("{value:?}"),
        "write the name as the machine says it",
    ))
}

/// The field a file kind is written under.
fn field_of(test: &Test) -> &'static str {
    if test.directory.is_some() {
        "tests.directory"
    } else if test.mount.is_some() {
        "tests.mount"
    } else if test.link.is_some() {
        "tests.link"
    } else if test.disk.is_some() {
        "tests.disk"
    } else {
        "tests.file"
    }
}

/// A refusal of one field.
fn invalid(
    path: &str,
    location: crate::error::Location,
    field: &str,
    problem: &str,
    expected: &str,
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
