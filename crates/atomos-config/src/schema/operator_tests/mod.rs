// SPDX-License-Identifier: Apache-2.0

//! The operator's own tests (Q-147, Q-186): a list of typed kinds, each a
//! claim the image carries beside the ones its configuration implies, asked
//! once and never again until it holds.
//!
//! An entry says its kind by the key it writes, and what it is asked of by
//! that key's value (Q-254): `file: /srv/backup/last`, `unit: wiki.service`,
//! `command: [/usr/lib/office/check, --quick]` -- run on the machine with no
//! shell. `holds: false` turns any kind round, and `timeout` is a command's or a
//! page's time limit. A command that reads the journal itself is refused: what
//! a unit logs after a command is asked by a test's `steps`, the command and
//! then a `journal` check ([`steps`]). A kind asked from outside -- `port`, `route`, `ping`,
//! `resolves`, `http`, `tls`, `ntp`, `dhcp`, `reachable`, `encrypted`, `audit`
//! -- says the network the prober asks it from in `from`.
//! What is measured, and the data's kinds, follow the plan
//! ([`docs/planning/tests.md`](../../../../../docs/planning/tests.md)).
//!
//! A test asked on the machine may carry `files` (roadmap M3.151, decision
//! 0277 §4): entries of the `files` block's shape, `from`, `to`, `mode` and
//! `owner` alone, each read by the reader that block reads it with. They are
//! never in what ships: `atomos test` lays them in the test's own layer, and
//! the test daemon copies each into place just before the test is asked --
//! not at boot, where a pool's dataset mounted over the place would hide it
//! -- and removes it after.
//!
//! A test may be a list of `steps` instead of one kind (decision 0277 §3,
//! roadmap M3.152): each a check, written as a test is but for the test's
//! own `name`, or an act -- a unit restarted, the machine disturbed, an
//! upgrade -- asked in a world of the test's own ([`steps`]).

mod said;
pub mod steps;

use atomos_yaml::Spanned;
use serde::Deserialize;

use self::said::{
    ADDRESS, AUDIT, AUTHENTICATED, BODY, COMMAND, CONTAINS, DHCP, DIRECTORY, DISK, ENCRYPTED, FILE,
    FILES, FREE, FROM, GROUP, HOLDS, HTTP, JOURNAL, JSON, KERNEL, KINDS, LATENCY, LINK, LISTENING,
    MEMORY, MESSAGE_ID, METHOD, MOUNT, NETWORK, NTP, PACKAGE, PING, PORT, PROCESS, REACHABLE,
    RESOLVES, ROUTE, SEVERITY, STATUS, SYSCTL, Said, TIMEOUT, TLS, TO, UNIT, USER, VALID_FOR,
    VALUE, VERSION, WITHIN, either,
};
use self::steps::Step;
use super::at;
use super::firewall::{Protocol, parse_port};
use super::units::{Duration, Program, Size};
use crate::error::{Error, Location};
use crate::schema::registry::{self, Absence, Block, Described, Field};

/// How long a command or a page is given where its test says nothing: ten
/// seconds.
pub const TIMEOUT_SECONDS: u32 = 10;

/// The status a page is to be answered with where its test says nothing.
pub const EXPECTED_STATUS: u16 = 200;

/// The method a page is asked with where its test says nothing.
pub const ASKED_METHOD: &str = "GET";

/// The most a request's `body` may hold: a mebibyte. A test sends an
/// application what it is asked in operation, a document, not an upload;
/// and the body travels inside the claims, which the daemon and the prober
/// read whole.
pub const LONGEST_BODY: u64 = 1024 * 1024;

/// The longest a test may take: ten minutes, past which it is no test but a
/// run of its own.
const LONGEST: u32 = 600;

/// One test.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Test {
    /// Described in [`Self::BLOCK`] as `name`.
    pub name: Spanned<String>,

    /// Described in [`Self::BLOCK`] as `command`.
    #[serde(default)]
    pub command: Option<Spanned<Program>>,
    /// Described in [`Self::BLOCK`] as `file`.
    #[serde(default)]
    pub file: Option<Spanned<String>>,
    /// Described in [`Self::BLOCK`] as `directory`.
    #[serde(default)]
    pub directory: Option<Spanned<String>>,
    /// Described in [`Self::BLOCK`] as `mount`.
    #[serde(default)]
    pub mount: Option<Spanned<String>>,
    /// Described in [`Self::BLOCK`] as `unit`.
    #[serde(default)]
    pub unit: Option<Spanned<String>>,
    /// Described in [`Self::BLOCK`] as `process`.
    #[serde(default)]
    pub process: Option<Spanned<String>>,
    /// Described in [`Self::BLOCK`] as `sysctl`.
    #[serde(default)]
    pub sysctl: Option<Spanned<String>>,
    /// Described in [`Self::BLOCK`] as `kernel`.
    #[serde(default)]
    pub kernel: Option<Spanned<String>>,
    /// Described in [`Self::BLOCK`] as `user`.
    #[serde(default)]
    pub user: Option<Spanned<String>>,
    /// Described in [`Self::BLOCK`] as `group`.
    ///
    /// A kind of Q-254's.
    #[serde(default)]
    pub group: Option<Spanned<String>>,
    /// Described in [`Self::BLOCK`] as `package`.
    ///
    /// A kind of Q-254's.
    #[serde(default)]
    pub package: Option<Spanned<String>>,
    /// Described in [`Self::BLOCK`] as `link`.
    ///
    /// A kind of Q-254's.
    #[serde(default)]
    pub link: Option<Spanned<String>>,
    /// Described in [`Self::BLOCK`] as `listening`.
    ///
    /// A kind of Q-254's.
    #[serde(default)]
    pub listening: Option<Spanned<String>>,
    /// Described in [`Self::BLOCK`] as `memory`.
    ///
    /// A kind of Q-256's.
    #[serde(default)]
    pub memory: Option<Spanned<Size>>,
    /// Described in [`Self::BLOCK`] as `disk`.
    ///
    /// A kind of Q-256's.
    #[serde(default)]
    pub disk: Option<Spanned<String>>,
    /// Described in [`Self::BLOCK`] as `port`.
    #[serde(default)]
    pub port: Option<Spanned<String>>,
    /// Described in [`Self::BLOCK`] as `route`.
    #[serde(default)]
    pub route: Option<Spanned<String>>,
    /// Described in [`Self::BLOCK`] as `ping`.
    #[serde(default)]
    pub ping: Option<Spanned<String>>,
    /// Described in [`Self::BLOCK`] as `resolves`.
    #[serde(default)]
    pub resolves: Option<Spanned<String>>,
    /// Described in [`Self::BLOCK`] as `http`.
    ///
    /// Read as written ([`super::address::Url`]).
    #[serde(default)]
    pub http: Option<Spanned<super::address::Url>>,
    /// Described in [`Self::BLOCK`] as `tls`.
    #[serde(default)]
    pub tls: Option<Spanned<String>>,
    /// Described in [`Self::BLOCK`] as `ntp`.
    #[serde(default)]
    pub ntp: Option<Spanned<String>>,
    /// Described in [`Self::BLOCK`] as `dhcp`.
    #[serde(default)]
    pub dhcp: Option<Spanned<String>>,
    /// Described in [`Self::BLOCK`] as `reachable`.
    #[serde(default)]
    pub reachable: Option<Spanned<Vec<Spanned<String>>>>,
    /// Described in [`Self::BLOCK`] as `encrypted`.
    #[serde(default)]
    pub encrypted: Option<Spanned<String>>,
    /// Described in [`Self::BLOCK`] as `audit`.
    #[serde(default)]
    pub audit: Option<Spanned<String>>,
    /// Described in [`Self::BLOCK`] as `latency`.
    ///
    /// A kind of Q-256's.
    #[serde(default)]
    pub latency: Option<Spanned<String>>,
    /// Described in [`Self::BLOCK`] as `journal`.
    #[serde(default)]
    pub journal: Option<Spanned<String>>,
    /// Described in [`Self::BLOCK`] as `postgres`.
    ///
    /// Q-362.
    #[serde(default)]
    pub postgres: super::removed::Removed<super::removed::Postgres>,
    /// Described in [`Self::BLOCK`] as `logged_by`.
    ///
    /// Decision 0277 §2.
    #[serde(default)]
    pub logged_by: super::removed::Removed<super::removed::LoggedBy>,

    /// Described in [`Self::BLOCK`] as `contains`.
    #[serde(default)]
    pub contains: Option<Spanned<String>>,
    /// Described in [`Self::BLOCK`] as `value`.
    #[serde(default)]
    pub value: Option<Spanned<String>>,
    /// Described in [`Self::BLOCK`] as `method`.
    #[serde(default)]
    pub method: Option<Spanned<String>>,
    /// Described in [`Self::BLOCK`] as `body`.
    ///
    /// Handed to the prober alone: Q-146.
    #[serde(default)]
    pub body: Option<Spanned<String>>,
    /// Described in [`Self::BLOCK`] as `json`.
    #[serde(default)]
    pub json: Option<Spanned<String>>,
    /// Described in [`Self::BLOCK`] as `valid_for`.
    #[serde(default)]
    pub valid_for: Option<Spanned<Duration>>,
    /// Described in [`Self::BLOCK`] as `message_id`.
    ///
    /// For a message of atomos's catalogue, a line is also matched by the name
    /// a program of atomos's wrote at the head of its text
    /// (`atomos_journal::identity`).
    #[serde(default)]
    pub message_id: Option<Spanned<String>>,
    /// Described in [`Self::BLOCK`] as `severity`.
    #[serde(default)]
    pub severity: Option<Spanned<String>>,
    /// Described in [`Self::BLOCK`] as `version`.
    #[serde(default)]
    pub version: Option<Spanned<String>>,
    /// Described in [`Self::BLOCK`] as `to`.
    #[serde(default)]
    pub to: Option<Spanned<String>>,
    /// Described in [`Self::BLOCK`] as `free`.
    #[serde(default)]
    pub free: Option<Spanned<Size>>,
    /// Described in [`Self::BLOCK`] as `within`.
    #[serde(default)]
    pub within: Option<Spanned<Duration>>,
    /// Described in [`Self::BLOCK`] as `from`.
    #[serde(default)]
    pub from: Option<Spanned<String>>,
    /// Described in [`Self::BLOCK`] as `by`.
    ///
    /// Round 15.
    #[serde(default)]
    pub by: Option<Spanned<String>>,
    /// Described in [`Self::BLOCK`] as `network`.
    ///
    /// For a kind that holds only on an answer, another than `from` is refused
    /// (`answered_where_asked`): a client reaches the machine at its address on
    /// its own network alone.
    #[serde(default)]
    pub network: Option<Spanned<String>>,
    /// Described in [`Self::BLOCK`] as `address`.
    #[serde(default)]
    pub address: Option<Spanned<String>>,
    /// Described in [`Self::BLOCK`] as `authenticated`.
    #[serde(default)]
    pub authenticated: Option<Spanned<bool>>,
    /// Described in [`Self::BLOCK`] as `status`.
    #[serde(default)]
    pub status: Option<Spanned<u16>>,
    /// Described in [`Self::BLOCK`] as `holds`.
    #[serde(default)]
    pub holds: Option<Spanned<bool>>,
    /// Described in [`Self::BLOCK`] as `timeout`.
    #[serde(default)]
    pub timeout: Option<Spanned<Duration>>,
    /// Described in [`Self::BLOCK`] as `on`.
    ///
    /// Round 15.
    #[serde(default)]
    pub on: Option<Spanned<String>>,

    /// Described in [`Self::BLOCK`] as `files`.
    ///
    /// Roadmap M3.151.
    #[serde(default)]
    pub files: Vec<TestFile>,

    /// Described in [`Self::BLOCK`] as `steps`.
    ///
    /// Decision 0277 §3, roadmap M3.152.
    #[serde(default)]
    pub steps: Option<Spanned<Vec<Step>>>,

    /// Whether it is written in the project file rather than in the
    /// machine's own: which file its `files`' sources are relative to. Never
    /// written; set as the project hands the test to its machine.
    #[serde(skip)]
    pub in_the_project: bool,
}

impl Described for Test {
    const BLOCK: &'static Block = {
        let (
            name,
            command,
            file,
            directory,
            mount,
            unit,
            process,
            sysctl,
            kernel,
            user,
            group,
            package,
            link,
            listening,
            memory,
            disk,
            port,
            route,
            ping,
            resolves,
            http,
            tls,
            ntp,
            dhcp,
            reachable,
            encrypted,
            audit,
            latency,
            journal,
            postgres,
            logged_by,
            contains,
            value,
            method,
            body,
            json,
            valid_for,
            message_id,
            severity,
            version,
            to,
            free,
            within,
            from,
            by,
            network,
            address,
            authenticated,
            status,
            holds,
            timeout,
            on,
            files,
            steps,
        ) = match None::<&Self> {
            Some(Self {
                name,
                command,
                file,
                directory,
                mount,
                unit,
                process,
                sysctl,
                kernel,
                user,
                group,
                package,
                link,
                listening,
                memory,
                disk,
                port,
                route,
                ping,
                resolves,
                http,
                tls,
                ntp,
                dhcp,
                reachable,
                encrypted,
                audit,
                latency,
                journal,
                postgres,
                logged_by,
                contains,
                value,
                method,
                body,
                json,
                valid_for,
                message_id,
                severity,
                version,
                to,
                free,
                within,
                from,
                by,
                network,
                address,
                authenticated,
                status,
                holds,
                timeout,
                on,
                files,
                steps,
                in_the_project: _,
            }) => (
                Some(name),
                Some(command),
                Some(file),
                Some(directory),
                Some(mount),
                Some(unit),
                Some(process),
                Some(sysctl),
                Some(kernel),
                Some(user),
                Some(group),
                Some(package),
                Some(link),
                Some(listening),
                Some(memory),
                Some(disk),
                Some(port),
                Some(route),
                Some(ping),
                Some(resolves),
                Some(http),
                Some(tls),
                Some(ntp),
                Some(dhcp),
                Some(reachable),
                Some(encrypted),
                Some(audit),
                Some(latency),
                Some(journal),
                Some(postgres),
                Some(logged_by),
                Some(contains),
                Some(value),
                Some(method),
                Some(body),
                Some(json),
                Some(valid_for),
                Some(message_id),
                Some(severity),
                Some(version),
                Some(to),
                Some(free),
                Some(within),
                Some(from),
                Some(by),
                Some(network),
                Some(address),
                Some(authenticated),
                Some(status),
                Some(holds),
                Some(timeout),
                Some(on),
                Some(files),
                Some(steps),
            ),
            None => (
                None, None, None, None, None, None, None, None, None, None, None, None, None, None,
                None, None, None, None, None, None, None, None, None, None, None, None, None, None,
                None, None, None, None, None, None, None, None, None, None, None, None, None, None,
                None, None, None, None, None, None, None, None, None, None, None, None,
            ),
        };
        &Block {
            name: "Test",
            help: "A test of the operator's own: a claim the image carries beside those its \
                configuration implies, written as one kind of test or as steps.",
            closed: true,
            fields: &[
                Field::of(
                    name,
                    "name",
                    registry::Kind::Identity,
                    Absence::Refused("the test's name, which its claim carries"),
                    "The test's name: its claim is `tests:<name>`.",
                )
                .naming("a test's name"),
                COMMAND.row(Field::of(
                    command,
                    COMMAND.key,
                    COMMAND.kind,
                    COMMAND.absence,
                    COMMAND.help,
                )),
                FILE.row(Field::of(
                    file,
                    FILE.key,
                    FILE.kind,
                    FILE.absence,
                    FILE.help,
                )),
                DIRECTORY.row(Field::of(
                    directory,
                    DIRECTORY.key,
                    DIRECTORY.kind,
                    DIRECTORY.absence,
                    DIRECTORY.help,
                )),
                MOUNT.row(Field::of(
                    mount,
                    MOUNT.key,
                    MOUNT.kind,
                    MOUNT.absence,
                    MOUNT.help,
                )),
                UNIT.row(Field::of(
                    unit,
                    UNIT.key,
                    UNIT.kind,
                    UNIT.absence,
                    UNIT.help,
                )),
                PROCESS.row(Field::of(
                    process,
                    PROCESS.key,
                    PROCESS.kind,
                    PROCESS.absence,
                    PROCESS.help,
                )),
                SYSCTL.row(Field::of(
                    sysctl,
                    SYSCTL.key,
                    SYSCTL.kind,
                    SYSCTL.absence,
                    SYSCTL.help,
                )),
                KERNEL.row(Field::of(
                    kernel,
                    KERNEL.key,
                    KERNEL.kind,
                    KERNEL.absence,
                    KERNEL.help,
                )),
                USER.row(Field::of(
                    user,
                    USER.key,
                    USER.kind,
                    USER.absence,
                    USER.help,
                )),
                GROUP.row(Field::of(
                    group,
                    GROUP.key,
                    GROUP.kind,
                    GROUP.absence,
                    GROUP.help,
                )),
                PACKAGE.row(Field::of(
                    package,
                    PACKAGE.key,
                    PACKAGE.kind,
                    PACKAGE.absence,
                    PACKAGE.help,
                )),
                LINK.row(Field::of(
                    link,
                    LINK.key,
                    LINK.kind,
                    LINK.absence,
                    LINK.help,
                )),
                LISTENING.row(Field::of(
                    listening,
                    LISTENING.key,
                    LISTENING.kind,
                    LISTENING.absence,
                    LISTENING.help,
                )),
                MEMORY.row(Field::of(
                    memory,
                    MEMORY.key,
                    MEMORY.kind,
                    MEMORY.absence,
                    MEMORY.help,
                )),
                DISK.row(Field::of(
                    disk,
                    DISK.key,
                    DISK.kind,
                    DISK.absence,
                    DISK.help,
                )),
                PORT.row(Field::of(
                    port,
                    PORT.key,
                    PORT.kind,
                    PORT.absence,
                    PORT.help,
                )),
                ROUTE.row(Field::of(
                    route,
                    ROUTE.key,
                    ROUTE.kind,
                    ROUTE.absence,
                    ROUTE.help,
                )),
                PING.row(Field::of(
                    ping,
                    PING.key,
                    PING.kind,
                    PING.absence,
                    PING.help,
                )),
                RESOLVES.row(Field::of(
                    resolves,
                    RESOLVES.key,
                    RESOLVES.kind,
                    RESOLVES.absence,
                    RESOLVES.help,
                )),
                HTTP.row(Field::of(
                    http,
                    HTTP.key,
                    HTTP.kind,
                    HTTP.absence,
                    HTTP.help,
                )),
                TLS.row(Field::of(tls, TLS.key, TLS.kind, TLS.absence, TLS.help)),
                NTP.row(Field::of(ntp, NTP.key, NTP.kind, NTP.absence, NTP.help)),
                DHCP.row(Field::of(
                    dhcp,
                    DHCP.key,
                    DHCP.kind,
                    DHCP.absence,
                    DHCP.help,
                )),
                REACHABLE.row(Field::of(
                    reachable,
                    REACHABLE.key,
                    REACHABLE.kind,
                    REACHABLE.absence,
                    REACHABLE.help,
                )),
                ENCRYPTED.row(Field::of(
                    encrypted,
                    ENCRYPTED.key,
                    ENCRYPTED.kind,
                    ENCRYPTED.absence,
                    ENCRYPTED.help,
                )),
                AUDIT.row(Field::of(
                    audit,
                    AUDIT.key,
                    AUDIT.kind,
                    AUDIT.absence,
                    AUDIT.help,
                )),
                LATENCY.row(Field::of(
                    latency,
                    LATENCY.key,
                    LATENCY.kind,
                    LATENCY.absence,
                    LATENCY.help,
                )),
                JOURNAL.row(Field::of(
                    journal,
                    JOURNAL.key,
                    JOURNAL.kind,
                    JOURNAL.absence,
                    JOURNAL.help,
                )),
                Field::removed(postgres),
                Field::removed(logged_by),
                CONTAINS.row(Field::of(
                    contains,
                    CONTAINS.key,
                    CONTAINS.kind,
                    CONTAINS.absence,
                    CONTAINS.help,
                )),
                VALUE.row(Field::of(
                    value,
                    VALUE.key,
                    VALUE.kind,
                    VALUE.absence,
                    VALUE.help,
                )),
                METHOD.row(Field::of(
                    method,
                    METHOD.key,
                    METHOD.kind,
                    METHOD.absence,
                    METHOD.help,
                )),
                BODY.row(Field::of(
                    body,
                    BODY.key,
                    BODY.kind,
                    BODY.absence,
                    BODY.help,
                )),
                JSON.row(Field::of(
                    json,
                    JSON.key,
                    JSON.kind,
                    JSON.absence,
                    JSON.help,
                )),
                VALID_FOR.row(Field::of(
                    valid_for,
                    VALID_FOR.key,
                    VALID_FOR.kind,
                    VALID_FOR.absence,
                    VALID_FOR.help,
                )),
                MESSAGE_ID.row(Field::of(
                    message_id,
                    MESSAGE_ID.key,
                    MESSAGE_ID.kind,
                    MESSAGE_ID.absence,
                    MESSAGE_ID.help,
                )),
                SEVERITY.row(Field::of(
                    severity,
                    SEVERITY.key,
                    SEVERITY.kind,
                    SEVERITY.absence,
                    SEVERITY.help,
                )),
                VERSION.row(Field::of(
                    version,
                    VERSION.key,
                    VERSION.kind,
                    VERSION.absence,
                    VERSION.help,
                )),
                TO.row(Field::of(to, TO.key, TO.kind, TO.absence, TO.help)),
                FREE.row(Field::of(
                    free,
                    FREE.key,
                    FREE.kind,
                    FREE.absence,
                    FREE.help,
                )),
                WITHIN.row(Field::of(
                    within,
                    WITHIN.key,
                    WITHIN.kind,
                    WITHIN.absence,
                    WITHIN.help,
                )),
                FROM.row(Field::of(
                    from,
                    FROM.key,
                    FROM.kind,
                    FROM.absence,
                    FROM.help,
                )),
                Field::of(
                    by,
                    "by",
                    registry::Kind::Fact,
                    Absence::Nothing(
                        "none: the test is asked on its machine, or from the network `from` names",
                    ),
                    "In a project's tests, the project's machine that asks the test of another, as \
                        a client does; never in a machine's own file.",
                )
                .naming("a machine's name"),
                NETWORK.row(Field::of(
                    network,
                    NETWORK.key,
                    NETWORK.kind,
                    NETWORK.absence,
                    NETWORK.help,
                )),
                ADDRESS.row(Field::of(
                    address,
                    ADDRESS.key,
                    ADDRESS.kind,
                    ADDRESS.absence,
                    ADDRESS.help,
                )),
                AUTHENTICATED.row(Field::of(
                    authenticated,
                    AUTHENTICATED.key,
                    AUTHENTICATED.kind,
                    AUTHENTICATED.absence,
                    AUTHENTICATED.help,
                )),
                STATUS.row(Field::of(
                    status,
                    STATUS.key,
                    STATUS.kind,
                    STATUS.absence,
                    STATUS.help,
                )),
                HOLDS.row(Field::of(
                    holds,
                    HOLDS.key,
                    HOLDS.kind,
                    HOLDS.absence,
                    HOLDS.help,
                )),
                TIMEOUT.row(Field::of(
                    timeout,
                    TIMEOUT.key,
                    TIMEOUT.kind,
                    TIMEOUT.absence,
                    TIMEOUT.help,
                )),
                Field::of(
                    on,
                    "on",
                    registry::Kind::Fact,
                    Absence::Nothing(
                        "none: the test is of the machine whose file writes it; a project's test \
                            names its machine, but one a machine asks of a site, a page or a name",
                    ),
                    "In a project's tests, the project's machine the test is of; never in a \
                        machine's own file.",
                )
                .naming("a machine's name"),
                FILES.row(Field::of(
                    files,
                    FILES.key,
                    FILES.kind,
                    FILES.absence,
                    FILES.help,
                )),
                Field::of(
                    steps,
                    "steps",
                    registry::Kind::List,
                    Absence::Nothing("none: the test is one check, of the kind it writes"),
                    "A test's checks and acts in place of one kind, done one after the other in a \
                        world of the test's own: each check written as a test is and claimed as \
                        `tests:<name>/<number>`, each act a `restart`, a `disturb` or an \
                        `upgrade`.",
                ),
            ],
        }
    };
}

/// A file a test places on the machine just before it is asked, and removes
/// after it (roadmap M3.151, decision 0277 §4): an entry of the `files`
/// block's shape -- each of its four fields the same value, read by the same
/// reader -- and nothing else of that block's: a test places one file, of
/// its owner and root's group, and never one atomos writes.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TestFile {
    /// Described in [`Self::BLOCK`] as `from`.
    pub from: Spanned<String>,

    /// Described in [`Self::BLOCK`] as `to`.
    pub to: Spanned<String>,

    /// Described in [`Self::BLOCK`] as `mode`.
    #[serde(default)]
    pub mode: Option<Spanned<super::files::Mode>>,

    /// Described in [`Self::BLOCK`] as `owner`.
    #[serde(default)]
    pub owner: Option<Spanned<String>>,
}

impl Described for TestFile {
    const BLOCK: &'static Block = {
        let (from, to, mode, owner) = match None::<&Self> {
            Some(Self {
                from,
                to,
                mode,
                owner,
            }) => (Some(from), Some(to), Some(mode), Some(owner)),
            None => (None, None, None, None),
        };
        &Block {
            name: "TestFile",
            help: "A file a test places on the machine just before it is asked and removes after \
                it: an entry of `files` with `from`, `to`, `mode` and `owner` alone, each read as \
                a copy's is, placed in root's group and never where atomos writes.",
            closed: true,
            fields: &[
                Field::of(
                    from,
                    "from",
                    registry::Kind::Fact,
                    Absence::Refused("the file the test places; nothing else says it"),
                    "The file on the build machine the test places: a path relative to the file \
                        that names the test -- the machine's, or the project's for a test the \
                        project writes -- or an absolute one.",
                )
                .naming("a path on the build machine"),
                Field::of(
                    to,
                    "to",
                    registry::Kind::Fact,
                    Absence::Refused("where the test places it; nothing else says it"),
                    "Where on the machine the file is placed.",
                )
                .naming("an absolute path"),
                Field::of(
                    mode,
                    "mode",
                    registry::Kind::Fact,
                    Absence::Derived(
                        "derived: Git's, 0644, or 0755 where the source's owner may execute it; \
                            refused without for a source that is absolute, whose links lead out \
                            of the directory of the file that names it, or that not everybody \
                            may read on the build machine",
                    ),
                    "The placed file's permission bits, octal and quoted: `\"0600\"`. A source \
                        that is absolute, whose links lead out of the directory of the file that \
                        names the test, or that not everybody may read on the build machine needs \
                        it.",
                )
                .naming("an octal mode"),
                Field::of(
                    owner,
                    "owner",
                    registry::Kind::Fact,
                    Absence::Filled("root"),
                    "The account that owns the placed file.",
                )
                .naming("an account's name"),
            ],
        }
    };
}

impl TestFile {
    /// The owner it is placed with, declared or defaulted.
    #[must_use]
    pub fn owner_or_default(&self) -> &str {
        self.owner.as_ref().map_or("root", |owner| &owner.value)
    }

    /// The declared mode as permission bits, or `None` where it declares
    /// none -- which the check holds to one that reads.
    #[must_use]
    pub fn declared_mode(&self) -> Option<u32> {
        self.mode
            .as_ref()
            .and_then(|mode| super::files::parse_mode(mode.value.written()))
    }
}

/// The keys a test's file takes, in the order the reader offers them.
pub const FILE_KEYS: [&str; 4] = ["from", "to", "mode", "owner"];

/// Why a key of the `files` block is no key of a test's file, where `field`
/// is one written in a block that takes [`FILE_KEYS`] alone: what the
/// reader's refusal of a key it does not know says besides (decision 0277
/// §4).
#[must_use]
pub fn not_a_test_s(field: &str, expected: &[&str]) -> Option<&'static str> {
    if expected != FILE_KEYS {
        return None;
    }
    Some(match field {
        "recursive" | "dot_files" => {
            "a test places one file at a time, each an entry of its `files` with its own `to` \
             (decision 0277 §4): write an entry for each file the test needs"
        }
        "group" => {
            "a test's file is its owner's, in root's group, as a copy is where it names no \
             group (decision 0277 §4): say who may read it with `mode` and `owner`"
        }
        "replaces_atomos" => {
            "a test's file never replaces what atomos writes: a place atomos writes is refused \
             for it (decision 0277 §4)"
        }
        _ => return None,
    })
}

/// Where no test places a file, each with what it is and why: the root
/// itself, which is no file; the system the image verifies block by block
/// (dm-verity) and that only it writes -- `/usr`, the links into it a merged
/// root keeps, the kernel's `/boot`, and the ESP at `/efi`, which Secure Boot
/// holds -- where a file a test placed would be a machine that does not
/// exist; and the kernel's own file systems, which hold what it presents.
const UNPLACEABLE: [(&[&str], &str, &str); 3] = [
    (
        &["/"],
        "a place that names no file",
        "the root is the directory every other is below, and a test places a file",
    ),
    (
        &[
            "/usr", "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/libx32", "/boot", "/efi",
        ],
        "a file placed inside the system the image verifies",
        "the system is the image's own, verified block by block, and written by its build \
         alone: a file a test placed there would be a machine that does not exist",
    ),
    (
        &["/proc", "/sys", "/dev"],
        "a file placed where the kernel presents itself",
        "/proc, /sys and /dev hold what the kernel shows of itself and of the devices, never a \
         file a program keeps",
    ),
];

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
    Http(
        &'a Spanned<super::address::Url>,
        Option<&'a Spanned<String>>,
    ),
    /// `tls`.
    Tls(&'a Spanned<String>),
    /// `ntp`.
    Ntp(&'a Spanned<String>),
    /// `dhcp`.
    Dhcp(&'a Spanned<String>),
    /// `reachable`.
    Reachable(&'a Spanned<Vec<Spanned<String>>>),
    /// `encrypted`.
    Encrypted(&'a Spanned<String>),
    /// `audit`.
    Audit(&'a Spanned<String>),
    /// `latency`, and how long it takes at most -- which the check requires.
    Latency(&'a Spanned<String>, Option<&'a Spanned<Duration>>),
    /// `journal`.
    Journal(&'a Spanned<String>),
}

impl Kind<'_> {
    /// Where it is asked from outside, by the prober from a network: the
    /// key it is written under, and where.
    #[must_use]
    pub fn from_outside(self) -> Option<(&'static str, Location)> {
        let written = match self {
            Self::Port(written)
            | Self::Route(written, _)
            | Self::Ping(written)
            | Self::Resolves(written)
            | Self::Tls(written)
            | Self::Ntp(written)
            | Self::Dhcp(written)
            | Self::Encrypted(written)
            | Self::Audit(written)
            | Self::Latency(written, _) => at(written),
            Self::Http(url, _) => at(url),
            Self::Reachable(ports) => at(ports),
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
            | Self::Journal(_) => return None,
        };
        Some((self.key(), written))
    }

    /// The key it is written under: `file`, `http`, `journal`.
    #[must_use]
    pub fn key(self) -> &'static str {
        match self {
            Self::Command(_) => COMMAND.key,
            Self::File(..) => FILE.key,
            Self::Directory(_) => DIRECTORY.key,
            Self::Mount(_) => MOUNT.key,
            Self::Unit(_) => UNIT.key,
            Self::Process(_) => PROCESS.key,
            Self::Sysctl(..) => SYSCTL.key,
            Self::Kernel(_) => KERNEL.key,
            Self::User(_) => USER.key,
            Self::Group(_) => GROUP.key,
            Self::Package(..) => PACKAGE.key,
            Self::Link(..) => LINK.key,
            Self::Listening(_) => LISTENING.key,
            Self::Memory(_) => MEMORY.key,
            Self::Disk(..) => DISK.key,
            Self::Port(_) => PORT.key,
            Self::Route(..) => ROUTE.key,
            Self::Ping(_) => PING.key,
            Self::Resolves(_) => RESOLVES.key,
            Self::Http(..) => HTTP.key,
            Self::Tls(_) => TLS.key,
            Self::Ntp(_) => NTP.key,
            Self::Dhcp(_) => DHCP.key,
            Self::Reachable(_) => REACHABLE.key,
            Self::Encrypted(_) => ENCRYPTED.key,
            Self::Audit(_) => AUDIT.key,
            Self::Latency(..) => LATENCY.key,
            Self::Journal(_) => JOURNAL.key,
        }
    }
}

impl Test {
    /// Where each thing it writes as one check is written: what a project's
    /// test, handed to its machine, is said of in the project file. Its
    /// steps are not among them -- each step's own are its
    /// (`steps::Step::spans`), read as the check it is.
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
            &self.to,
            &self.port,
            &self.route,
            &self.ping,
            &self.resolves,
            &self.tls,
            &self.ntp,
            &self.dhcp,
            &self.encrypted,
            &self.audit,
            &self.latency,
            &self.journal,
            &self.contains,
            &self.value,
            &self.method,
            &self.body,
            &self.json,
            &self.message_id,
            &self.severity,
            &self.from,
            &self.network,
            &self.address,
            &self.on,
            &self.by,
        ];
        let mut spans: Vec<Location> = std::iter::once(at(&self.name))
            .chain(texts.into_iter().flatten().map(at))
            .collect();
        spans.extend(self.http.as_ref().map(at));
        spans.extend(self.command.as_ref().map(at));
        spans.extend(self.memory.as_ref().map(at));
        spans.extend(self.free.as_ref().map(at));
        spans.extend(self.within.as_ref().map(at));
        spans.extend(self.valid_for.as_ref().map(at));
        spans.extend(self.reachable.as_ref().map(at));
        spans.extend(self.authenticated.as_ref().map(at));
        spans.extend(self.status.as_ref().map(at));
        spans.extend(self.holds.as_ref().map(at));
        spans.extend(self.timeout.as_ref().map(at));
        for file in &self.files {
            spans.extend([at(&file.from), at(&file.to)]);
            spans.extend(file.mode.as_ref().map(at));
            spans.extend(file.owner.as_ref().map(at));
        }
        spans
    }

    /// What it asks, each with its claim's id: the test itself where it
    /// writes a kind, and where it writes steps each check among them, as
    /// a test named `<name>/<number>` -- its claim `tests:<name>/<number>`,
    /// a step counted from one (decision 0277 §6).
    #[must_use]
    pub fn checks(&self) -> Vec<std::borrow::Cow<'_, Self>> {
        match &self.steps {
            None => vec![std::borrow::Cow::Borrowed(self)],
            Some(steps) => steps
                .value
                .iter()
                .enumerate()
                .filter(|(_, step)| step.act().is_none())
                .map(|(index, step)| std::borrow::Cow::Owned(step.check(self, index + 1)))
                .collect(),
        }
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
                .map(|link| Kind::Link(link, self.to.as_ref())),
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
            self.reachable.as_ref().map(Kind::Reachable),
            self.encrypted.as_ref().map(Kind::Encrypted),
            self.audit.as_ref().map(Kind::Audit),
            self.latency
                .as_ref()
                .map(|port| Kind::Latency(port, self.within.as_ref())),
            self.journal.as_ref().map(Kind::Journal),
        ]
    }

    /// The status a page is to be answered with.
    #[must_use]
    pub fn status_or_default(&self) -> u16 {
        self.status
            .as_ref()
            .map_or(EXPECTED_STATUS, |status| status.value)
    }

    /// The method a page is asked with: `GET` where none is written, the
    /// tool's own behaviour (rules.md, "Defaults and absence").
    #[must_use]
    pub fn method_or_default(&self) -> &str {
        self.method
            .as_ref()
            .map_or(ASKED_METHOD, |method| method.value.as_str())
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
        self.authenticated
            .as_ref()
            .is_some_and(|authenticated| authenticated.value)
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
            .unwrap_or(TIMEOUT_SECONDS)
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
        if let Some(machine) = &test.by {
            return Err(invalid(
                path,
                at(machine),
                "tests.by",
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

/// A test another machine asks (`by`) of steps: refused, as steps are done
/// in a world of their own, where only the machine they are of has a line
/// to its daemon (decision 0277 §3).
fn no_steps_asked(path: &str, test: &Test) -> Result<(), Error> {
    let Some(steps) = &test.steps else {
        return Ok(());
    };
    let machine = test
        .by
        .as_ref()
        .map_or("", |machine| machine.value.as_str());
    Err(invalid(
        path,
        at(steps),
        "tests.steps",
        "steps asked by another machine",
        "steps beside no `by`: the machine `on` names asks its checks of itself, and the \
         prober from its networks",
        format!("steps beside by: {machine}"),
        "take `by` out, and ask what a machine is to reach of another as a test of its own \
         with `by`: a test's steps are done in a world of their own, where only the machine \
         they are of has a line to its daemon",
    ))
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
    no_steps_asked(path, test)?;
    claim_named(path, test)?;
    let kind = one_kind(path, test)?;
    checked(
        path,
        &Test {
            on: None,
            ..test.clone()
        },
        kind,
    )?;
    let from = test
        .by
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
        ("tests.authenticated", test.authenticated.as_ref().map(at)),
    ] {
        if let Some(location) = location {
            return refused(
                location,
                field,
                (
                    "a field of a test the prober asks, in one a machine asks",
                    "no from, no network and no authenticated: a machine asks by the name its resolver \
                     answers",
                ),
                format!("{field} beside by: {from}"),
                "take it out, or ask the test from a network",
            );
        }
    }
    no_request(path, test, &from)?;
    match kind {
        Kind::Port(port) => match (&test.on, parse_port(&port.value)) {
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
        Kind::Tls(named) | Kind::Resolves(named) => named_itself(path, test, named),
        Kind::Http(url, _) => {
            named_itself(path, test, url)?;
            if url.value.as_written().starts_with("https://") {
                return Ok(());
            }
            Err(crate::error::Invalid::of_address(
                path,
                "tests.http",
                url,
                (
                    "a page in the clear asked from a machine",
                    "a page over TLS: https://",
                    "a machine asks a page over TLS, with its certificate checked; a page in the \
                     clear is the prober's to ask: ask it from a network",
                ),
            )
            .at())
        }
        kind => {
            let (key, location) = kind.from_outside().unwrap_or((kind.key(), at(&test.name)));
            refused(
                location,
                "tests.by",
                (
                    "a kind a machine does not ask of another",
                    "port, tls, http or resolves from a machine; every other kind from a \
                     network, or on the machine",
                ),
                format!("{key} asked by {from}"),
                "ask it from a network, by the prober, or write it on the machine it is of",
            )
        }
    }
}

/// No request of an application's in a test a machine asks: a page a
/// machine asks is the world's, which `atomos test` serves as the test says
/// it is to be answered (M1.7) -- what is tested is the machine's way to
/// it. A request and a node of its answer would be asked of nothing but the
/// test's own words there.
fn no_request(path: &str, test: &Test, from: &str) -> Result<(), Error> {
    for (field, location) in [
        ("tests.method", test.method.as_ref().map(at)),
        ("tests.body", test.body.as_ref().map(at)),
        ("tests.json", test.json.as_ref().map(at)),
    ] {
        if let Some(location) = location {
            return Err(invalid(
                path,
                location,
                field,
                "a request of an application's, in a test a machine asks",
                "http with status and contains alone, from a machine: the page it asks is the \
                 world's",
                format!("{field} beside by: {from}"),
                "ask the application's page from a network, with `from`: a page a machine asks \
                 is the world's, which answers as the test says",
            ));
        }
    }
    Ok(())
}

/// A kind that names what it asks, with no `on` beside it.
fn named_itself(
    path: &str,
    test: &Test,
    named: &Spanned<impl std::fmt::Debug>,
) -> Result<(), Error> {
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

/// The kinds a test or a check among its steps writes one of, apart by
/// commas: `command, file, ..., journal`.
fn kinds_listed() -> String {
    KINDS.map(|kind| kind.key).join(", ")
}

/// One test, on its own terms: one kind, or steps.
fn one(path: &str, test: &Test) -> Result<(), Error> {
    claim_named(path, test)?;
    if let Some(steps) = &test.steps {
        return steps::validate(path, test, steps);
    }
    checked(path, test, one_kind(path, test)?)
}

/// A test's name, as its claim's: `tests:<name>`.
fn claim_named(path: &str, test: &Test) -> Result<(), Error> {
    super::units::named(
        path,
        "tests.name",
        &test.name,
        atomos_brake::kept::NAME,
        "is its claim's, tests:<name>, in every report the test is in",
    )
}

/// The one kind a test of no steps writes: refused where it writes none, or
/// more than one.
fn one_kind<'t>(path: &str, test: &'t Test) -> Result<Kind<'t>, Error> {
    test.kind().ok_or_else(|| {
        let written = test.kinds().into_iter().flatten().count();
        invalid(
            path,
            at(&test.name),
            "tests",
            if written == 0 {
                "a test that says no kind"
            } else {
                "a test that says more than one kind"
            },
            &format!(
                "one of {}; or steps, each one of them or an act",
                kinds_listed()
            ),
            format!("{written} kinds"),
            "write one kind a test, and a test of its own for each other; or write steps",
        )
    })
}

/// A test that writes one kind, or a check among a test's steps, on its own
/// terms: what its kind takes and nothing another does.
fn checked(path: &str, test: &Test, kind: Kind<'_>) -> Result<(), Error> {
    written_out(path, test)?;
    beside(path, test)?;
    placed(path, test)?;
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
    match kind {
        Kind::File(where_, _)
        | Kind::Directory(where_)
        | Kind::Mount(where_)
        | Kind::Link(where_, _)
        | Kind::Disk(where_, _) => absolute(path, where_, field_of(test)),
        Kind::Listening(port) => a_port_of(path, port, "tests.listening"),
        Kind::Port(port) => a_port(path, port),
        Kind::Route(to, port) => {
            if let Some(port) = port {
                a_port(path, port)?;
            }
            elsewhere(path, test, to, "tests.route")
        }
        Kind::Ping(to) => elsewhere(path, test, to, "tests.ping"),
        Kind::Resolves(name) => a_name(path, name),
        Kind::Http(url, _) => {
            a_page(path, url)?;
            requested(path, test)
        }
        Kind::Tls(site) => {
            a_site(path, site)?;
            horizon(path, test)
        }
        Kind::Journal(unit) => journaled(path, test, unit),
        Kind::Dhcp(within) => a_range(path, within),
        Kind::Reachable(ports) => reachable(path, test, ports),
        Kind::Encrypted(port) => encrypted(path, port),
        Kind::Latency(port, _) => latent(path, port),
        Kind::Audit(target) => audited(path, target),
        // A name of the machine's own, each by its own words.
        kind => worded(path, kind),
    }
}

/// The parts `atomos coverage show` leaves open in a test it proposes, each
/// what only the test's author knows (decision 0277 §9): a page's path, a
/// name the service answers, a file.
pub const OPEN_PARTS: [&str; 3] = ["<page>", "<name>", "<file>"];

/// The part of a test `atomos coverage show` proposed and left open, where
/// `value` holds one ([`OPEN_PARTS`]): written as no URL, name or path a
/// person writes is (RFC 3986 has no angle brackets in a URL).
#[must_use]
pub fn open_part(value: &str) -> Option<&'static str> {
    OPEN_PARTS.into_iter().find(|part| value.contains(part))
}

/// A test whose kind is written out: no part of it that a proposal left
/// open ([`open_part`]) in the field a proposal writes it in -- refused at
/// that field, since such a test asks nothing its author meant.
fn written_out(path: &str, test: &Test) -> Result<(), Error> {
    fn of(field: Option<&Spanned<String>>) -> Option<(Location, &str)> {
        field.map(|field| (at(field), field.value.as_str()))
    }
    let open = [
        (
            "tests.http",
            test.http
                .as_ref()
                .map(|url| (at(url), url.value.as_written())),
        ),
        ("tests.resolves", of(test.resolves.as_ref())),
        ("tests.file", of(test.file.as_ref())),
    ]
    .into_iter()
    .find_map(|(field, written)| {
        let (location, words) = written?;
        Some((field, location, open_part(words)?))
    });
    let Some((field, location, open)) = open else {
        return Ok(());
    };
    Err(invalid(
        path,
        location,
        field,
        "a part of a proposed test still to be written",
        "what only you know in its place: for <page> the page's path, for <name> a name the \
         service answers, for <file> the file",
        open.to_owned(),
        "write it: `atomos coverage show` proposed this test and left this part to you, \
         which nothing atomos derives can know",
    ))
}

/// A kind that names something by a word: a unit, a process, a setting, a
/// module, an account, a group or a package -- each written as it is named;
/// any other kind [`checked`] leaves here has no word to hold.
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
            // The characters the test daemon reads a setting's name of, as
            // `sysctl.d(5)` spells it: no `@` or `:`, which `word` lets by.
            |key| key.contains('.') && !key.contains("..") && !key.contains(['@', ':']),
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
        // A command; a clock's network, which the file as a whole is held
        // to declaring; and memory, a size, which is more than nothing as it
        // is read.
        _ => Ok(()),
    }
}

/// Whether `value` is a name DNS has: labels of letters, digits and hyphens,
/// apart by dots, a dot at its end or none.
fn named(value: &str) -> bool {
    super::dns_name(value.strip_suffix('.').unwrap_or(value))
}

/// A site whose certificate a test asks for: a name, and a port after a
/// colon where it is not 443, read by atomos-uri's one reader of an
/// authority.
fn a_site(path: &str, site: &Spanned<String>) -> Result<(), Error> {
    if super::address::Site::read(&site.value, 443).is_some_and(|site| site.is_named_or_ipv4()) {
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

/// A page a test asks for: `http://` or `https://`, a host, a port where it
/// is not the scheme's, and a path -- nothing a shell or a line would read
/// as more than that.
fn a_page(path: &str, url: &Spanned<super::address::Url>) -> Result<(), Error> {
    if url
        .value
        .reference()
        .and_then(super::address::Page::of)
        .is_some_and(|page| page.site.is_named_or_ipv4())
    {
        return Ok(());
    }
    Err(crate::error::Invalid::of_address(
        path,
        "tests.http",
        url,
        (
            "not a page a browser is asked for",
            "a URL: http:// or https://, a host, a port where it is not the scheme's, a path",
            "write it as a browser's address bar has it: https://wiki.example.org/health",
        ),
    )
    .at())
}

/// The methods whose request carries no content (RFC 9110, section 9.3):
/// `GET`, `HEAD`, `DELETE` and `TRACE`, where content has no defined
/// meaning or is forbidden, and `CONNECT`, which has none.
const WITHOUT_CONTENT: [&str; 5] = ["GET", "HEAD", "DELETE", "TRACE", "CONNECT"];

/// The longest method a test may name: 32 letters. The longest IANA's
/// registry of HTTP methods holds has 17.
const LONGEST_METHOD: usize = 32;

/// What a page's request is and what its answer is held to beside its
/// status: a method of RFC 9110's grammar, in capitals as every registered
/// one is; a body only with a method whose request carries content, and
/// only as a path on the build machine; a JSONPath query RFC 9535 reads,
/// never beside `contains` -- one text is never read two ways
/// (rules.md): `contains` is the page's, and a part of a node's text is
/// RFC 9535's own `search()` -- and nothing of an answer's content where
/// the method is `HEAD`, whose answer has none.
fn requested(path: &str, test: &Test) -> Result<(), Error> {
    if let Some(method) = &test.method
        && !a_method(&method.value)
    {
        return Err(invalid(
            path,
            at(method),
            "tests.method",
            "not a method a page is asked with",
            "an HTTP method as RFC 9110 names it, in capitals: GET, POST, PUT, PATCH, DELETE",
            format!("{:?}", method.value),
            "write the method in capitals, as the server reads it: methods are case-sensitive",
        ));
    }
    let method = test.method_or_default();
    if let Some(body) = &test.body {
        if WITHOUT_CONTENT.contains(&method) {
            return Err(invalid(
                path,
                at(body),
                "tests.body",
                "a body beside a method whose request carries none",
                "a method that carries content beside body: POST, PUT, PATCH",
                format!("body beside {method}"),
                "write the method the application takes the body with; a GET, HEAD, DELETE, \
                 TRACE or CONNECT carries none (RFC 9110, section 9.3)",
            ));
        }
        built_here(path, body)?;
    }
    let content = [
        ("tests.json", test.json.as_ref()),
        ("tests.contains", test.contains.as_ref()),
    ];
    if method == "HEAD"
        && let Some((field, written)) = content
            .into_iter()
            .find_map(|(field, written)| Some((field, written?)))
    {
        return Err(invalid(
            path,
            at(written),
            field,
            "what an answer to HEAD holds, which has no content",
            "status alone beside method: HEAD",
            format!("{} beside method: HEAD", field.trim_start_matches("tests.")),
            "ask what the page holds with GET; HEAD's answer is its header alone (RFC 9110, \
             section 9.3.2)",
        ));
    }
    let Some(json) = &test.json else {
        return Ok(());
    };
    if let Some(contains) = &test.contains {
        return Err(invalid(
            path,
            at(contains),
            "tests.contains",
            "a text beside a JSONPath query, which would read the answer two ways",
            "json and, where it says, value: what the node selected is",
            "contains beside json".to_owned(),
            "ask a part of a node's text in the query itself, with RFC 9535's search(): \
             $[?search(@.state, 'ok')]",
        ));
    }
    let query = atomos_jsonpath::Query::read(&json.value).map_err(|refusal| {
        invalid(
            path,
            at(json),
            "tests.json",
            "not a JSONPath query",
            "a query as RFC 9535 writes one, from the root: $.state, $.items[0].name, \
             $[?@.ready == true]",
            format!("{:?}: {}", json.value, atomos_error::said(&refusal)),
            "write the query from $, the answer's root, as RFC 9535 reads it",
        )
    })?;
    // RFC 9535 reads a pattern no text matches, and its test is then false
    // on every answer: a test that could only answer one way, refused.
    match query.unmatchable() {
        None => Ok(()),
        Some(refusal) => Err(invalid(
            path,
            at(json),
            "tests.json",
            "a pattern of match() or search() that no text matches, so that the test \
             answers the same whatever the answer holds",
            "an I-Regexp (RFC 9485) in quotes, such as 'hall-[0-9]+': no anchors, '.' any \
             character, '[a-z]' a class, '(a|b)' either",
            format!("{:?}: {}", json.value, atomos_error::said(refusal)),
            "write the pattern as an I-Regexp in quotes; match() holds it to the whole text, \
             search() finds it anywhere",
        )),
    }
}

/// Whether `value` is a method of RFC 9110's grammar (a token) as IANA's
/// registry writes every method: capital letters and hyphens, a letter
/// first, [`LONGEST_METHOD`] at most.
fn a_method(value: &str) -> bool {
    (1..=LONGEST_METHOD).contains(&value.len())
        && value.starts_with(|first: char| first.is_ascii_uppercase())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_uppercase() || byte == b'-')
}

/// A path on the build machine (rules.md, "Values"): relative to the file
/// that names it, never climbing out of its directory, or absolute -- no
/// `~`, no variable of the shell, no character a line would end at.
fn built_here(path: &str, written: &Spanned<String>) -> Result<(), Error> {
    let value = &written.value;
    if !value.is_empty()
        && !value.starts_with('~')
        && !value.ends_with('/')
        && !value.contains('$')
        && !value.chars().any(char::is_control)
        && !value.split('/').any(|part| part == "..")
    {
        return Ok(());
    }
    Err(invalid(
        path,
        at(written),
        "tests.body",
        "not a file on the build machine",
        "a path relative to the file that names it, with no .. in it, or absolute: \
         ./tests/calibration.json",
        format!("{value:?}"),
        "write the path of the file the request is to carry, from the directory this file is in",
    ))
}

/// A certificate's horizon (`valid_for`): whole seconds, at least one --
/// a certificate's validity is counted in seconds -- and never beside a
/// certificate turned round, which is one no root trusts, whose horizon
/// says nothing.
fn horizon(path: &str, test: &Test) -> Result<(), Error> {
    let Some(valid_for) = &test.valid_for else {
        return Ok(());
    };
    if let Some(holds) = &test.holds
        && !holds.value
    {
        return Err(invalid(
            path,
            at(holds),
            "tests.holds",
            "a horizon of a certificate that is not to be trusted",
            "holds: true, or no holds, beside valid_for",
            "valid_for beside holds: false".to_owned(),
            "take valid_for out: turned round, tls asks for a certificate no root trusts, \
             whose horizon says nothing",
        ));
    }
    let milliseconds = valid_for.value.milliseconds();
    if milliseconds >= 1_000 && milliseconds.is_multiple_of(1_000) {
        return Ok(());
    }
    Err(invalid(
        path,
        at(valid_for),
        "tests.valid_for",
        "not a horizon a certificate is held to",
        "a duration of whole seconds, a second at least: 30d, 12h",
        format!("{:?}", valid_for.value.to_string()),
        "a certificate's validity ends on a second: write the horizon in s, min, h or d",
    ))
}

/// The length of a `MESSAGE_ID`: 128 bits as hexadecimal digits.
const MESSAGE_ID_DIGITS: usize = 32;

/// A unit's lines asked of: the unit named as `unit` names one, and what
/// the line is to be -- `contains`, `message_id`, `severity`, one at
/// least, each of its own form: a part of a line no line need hold, 32
/// hexadecimal digits in lower case, one of syslog's names.
fn journaled(path: &str, test: &Test, unit: &Spanned<String>) -> Result<(), Error> {
    word(
        path,
        unit,
        (
            "tests.journal",
            "a unit's name: wiki.service, nginx.service",
        ),
        |unit| unit.contains('.') && !unit.starts_with('.'),
    )?;
    if test.contains.is_none() && test.message_id.is_none() && test.severity.is_none() {
        return Err(invalid(
            path,
            at(unit),
            "tests.journal",
            "a unit's journal with no line to find in it",
            "contains, message_id or severity beside journal: what the line is",
            "journal without contains, message_id or severity".to_owned(),
            "write what the unit's line holds, the identifier it carries, or the severity it \
             is at",
        ));
    }
    if let Some(contains) = &test.contains
        && contains.value.trim().is_empty()
    {
        return Err(invalid(
            path,
            at(contains),
            "tests.contains",
            "a line of the journal that every line holds",
            "what the unit's line holds, and not every line",
            format!("{:?}", contains.value),
            "write a part of the line the unit says, which another line would not hold",
        ));
    }
    if let Some(identifier) = &test.message_id
        && !(identifier.value.len() == MESSAGE_ID_DIGITS
            && identifier
                .value
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)))
    {
        return Err(invalid(
            path,
            at(identifier),
            "tests.message_id",
            "not a message's identifier",
            "32 hexadecimal digits in lower case, as systemd's catalogue writes MESSAGE_ID: \
             39f53479d3a045ac8e11786248231fbf",
            format!("{:?}", identifier.value),
            "write the identifier as `journalctl --output=verbose` shows it, without dashes",
        ));
    }
    if let Some(severity) = &test.severity
        && atomos_journal::Priority::of_word(&severity.value).is_none()
    {
        return Err(invalid(
            path,
            at(severity),
            "tests.severity",
            "not a severity of the journal's",
            "one of syslog's names: emerg, alert, crit, err, warning, notice, info, debug",
            format!("{:?}", severity.value),
            "write the severity as `journalctl --priority` names it: the line is to be at it \
             or more severe",
        ));
    }
    Ok(())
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
fn reachable(path: &str, test: &Test, ports: &Spanned<Vec<Spanned<String>>>) -> Result<(), Error> {
    for port in &ports.value {
        a_port(path, port)?;
    }
    if ports.value.is_empty() && test.negated() {
        return Err(invalid(
            path,
            at(ports),
            "tests.reachable",
            "no port, turned round",
            "a port at least, where none of them is to answer",
            "reachable: [] beside not".to_owned(),
            "name the ports that are not to answer; that nothing answers is `reachable: []`",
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

/// What an auditor is asked of: `ssh`, or a TLS server by its name, and a
/// port after a colon where it is not 443, as `tls` writes it.
fn audited(path: &str, target: &Spanned<String>) -> Result<(), Error> {
    if target.value == "ssh"
        || super::address::Site::read(&target.value, 443)
            .is_some_and(|site| site.is_named_or_ipv4())
    {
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

/// A test's files, each by the readers of the `files` block, each placed
/// once and outside the system, beside a kind the machine asks of itself --
/// and none of them what the test's own kind asks of.
fn placed(path: &str, test: &Test) -> Result<(), Error> {
    let Some(first) = test.files.first() else {
        return Ok(());
    };
    if let Some(machine) = &test.by {
        return Err(invalid(
            path,
            at(&first.to),
            "tests.files",
            "files placed for a test another machine asks",
            "files beside a test the machine it is of asks of itself",
            format!("files beside by: {}", machine.value),
            "a file is placed on the machine whose daemon asks the test, just before it asks it; \
             this one is asked by another machine, at a moment this one does not know: write the \
             files on a test the machine asks of itself",
        ));
    }
    if let Some((key, _)) = test.kind().and_then(Kind::from_outside) {
        return Err(invalid(
            path,
            at(&first.to),
            "tests.files",
            "files placed for a test asked from outside",
            "files beside a kind the machine asks of itself: command, file, directory, mount, \
             unit, process, sysctl, kernel, user, group, package, link, listening, memory or \
             disk",
            format!("files beside {key}"),
            "the machine's daemon places a file just before it asks the test, and takes it away \
             after; the prober asks this one at a moment the machine does not know: write the \
             test as steps -- a `command` with the files that puts them where the page is to \
             find them, then this check -- or ask what the file is for with a kind the machine \
             asks",
        ));
    }
    let mut seen: Vec<&Spanned<String>> = Vec::new();
    for file in &test.files {
        super::files::validate_source(path, &file.from, "tests.files.from")?;
        if let Some((within_it, problem, why)) =
            UNPLACEABLE.iter().find_map(|(places, problem, why)| {
                let within_it = places.iter().find(|place| within(&file.to.value, place))?;
                Some((within_it, problem, why))
            })
        {
            return Err(invalid(
                path,
                at(&file.to),
                "tests.files.to",
                problem,
                "a place the machine writes: below /srv, /var/lib, /etc or a home",
                format!("{:?}, within {within_it}", file.to.value),
                &format!(
                    "{why}. Place it where what the machine reads is kept -- an application's \
                     data below /srv or /var/lib, its configuration below /etc"
                ),
            ));
        }
        // After the system's own places, whose refusal says where to place
        // it instead: what is left of the hardening, and above systemd's
        // directories under /etc.
        super::files::validate_destination(path, &file.to, "tests.files.to", true)?;
        if let Some(earlier) = seen
            .iter()
            .find(|earlier| overlap(&earlier.value, &file.to.value))
        {
            return Err(invalid(
                path,
                at(&file.to),
                "tests.files.to",
                "a place a test places two files at, or one below another",
                "a `to` of its own for each file, none below another",
                format!(
                    "{:?}, and {:?} at line {}",
                    file.to.value,
                    earlier.value,
                    earlier.defined.line()
                ),
                "the second would find its place taken by the first, or below a file: give each \
                 file a place of its own",
            ));
        }
        seen.push(&file.to);
        super::files::validate_stated_mode(
            path,
            (&file.from, file.mode.as_ref()),
            "tests.files.mode",
        )?;
        if let Some(owner) = &file.owner {
            super::files::validate_account(path, owner, "tests.files.owner")?;
        }
    }
    proven_by_its_kind(path, test)
}

/// A test whose kind asks of a path one of its own files is placed at, or a
/// directory above one: what the placing makes true, which proves nothing of
/// the machine -- a file a test placed is never what proves it holds; its
/// oracle is its kind.
fn proven_by_its_kind(path: &str, test: &Test) -> Result<(), Error> {
    let Some(Kind::File(asked, _) | Kind::Directory(asked) | Kind::Link(asked, _)) = test.kind()
    else {
        return Ok(());
    };
    let Some(file) = test
        .files
        .iter()
        .find(|file| within(&file.to.value, &asked.value))
    else {
        return Ok(());
    };
    Err(invalid(
        path,
        at(asked),
        field_of(test),
        "a test that asks of what it places itself",
        "a kind that asks of what the machine does with the file, not of the file placed",
        format!("{:?}, where it places {:?}", asked.value, file.to.value),
        "a file a test placed is there because the test placed it, whatever the machine does: \
         ask what the machine makes of it -- a `command` that reads it, a `file` the machine \
         writes from it",
    ))
}

/// Whether one of two places is the other, or below it: two files no machine
/// can hold at once.
#[must_use]
pub fn overlap(one: &str, other: &str) -> bool {
    within(one, other) || within(other, one)
}

/// Whether `path` is `directory` or below it.
fn within(path: &str, directory: &str) -> bool {
    path == directory
        || path
            .strip_prefix(directory)
            .is_some_and(|rest| rest.starts_with('/'))
}

/// Each field a kind takes: the field, where it is written, whether no
/// kind beside it takes it, and the kinds that do.
fn unwanted(test: &Test) -> [(Said, Option<Location>, bool, &'static [Said]); 12] {
    [
        (
            CONTAINS,
            test.contains.as_ref().map(at),
            test.file.is_none() && test.http.is_none() && test.journal.is_none(),
            &[FILE, HTTP, JOURNAL],
        ),
        (
            VALUE,
            test.value.as_ref().map(at),
            test.sysctl.is_none() && test.json.is_none(),
            &[SYSCTL, JSON],
        ),
        (
            METHOD,
            test.method.as_ref().map(at),
            test.http.is_none(),
            &[HTTP],
        ),
        (
            BODY,
            test.body.as_ref().map(at),
            test.http.is_none(),
            &[HTTP],
        ),
        (
            JSON,
            test.json.as_ref().map(at),
            test.http.is_none(),
            &[HTTP],
        ),
        (
            VALID_FOR,
            test.valid_for.as_ref().map(at),
            test.tls.is_none(),
            &[TLS],
        ),
        (
            MESSAGE_ID,
            test.message_id.as_ref().map(at),
            test.journal.is_none(),
            &[JOURNAL],
        ),
        (
            SEVERITY,
            test.severity.as_ref().map(at),
            test.journal.is_none(),
            &[JOURNAL],
        ),
        (
            TIMEOUT,
            test.timeout.as_ref().map(at),
            test.command.is_none() && test.http.is_none(),
            &[COMMAND, HTTP],
        ),
        (
            STATUS,
            test.status.as_ref().map(at),
            test.http.is_none(),
            &[HTTP],
        ),
        (
            ADDRESS,
            test.address.as_ref().map(at),
            test.resolves.is_none(),
            &[RESOLVES],
        ),
        (
            AUTHENTICATED,
            test.authenticated.as_ref().map(at),
            test.resolves.is_none(),
            &[RESOLVES],
        ),
    ]
}

/// What a kind takes beside it, and nothing another kind does.
fn beside(path: &str, test: &Test) -> Result<(), Error> {
    for (field, location, alone, kinds) in unwanted(test) {
        if let (Some(location), true) = (location, alone) {
            return Err(another_kind(
                path,
                location,
                &format!("tests.{}", field.key),
                &either(kinds),
            ));
        }
    }
    from_outside(path, test)?;
    no_journal_read(path, test)?;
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
            "write the value, as the kernel shows it under /proc/sys",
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

/// A command that reads the journal itself, by `journalctl`: refused, as it
/// read the journal once and raced journald for a line not read from its
/// unit's stream yet (effect stage, 2026-12-20 and 2026-12-21), or found a
/// file rotated under it. What a unit logs after a command is a test's
/// steps: the command, then a `journal` check, which the test daemon asks
/// once the machine has settled (decision 0277 §3).
fn no_journal_read(path: &str, test: &Test) -> Result<(), Error> {
    let Some(command) = &test.command else {
        return Ok(());
    };
    if !crate::expectations::reading::reads_the_journal(&command.value.join(" ")) {
        return Ok(());
    }
    Err(invalid(
        path,
        at(command),
        "tests.command",
        "a command that reads the journal itself",
        "a command that does what is tested, and a `journal` check of the unit after it, as \
         steps of one test",
        format!("{:?}", command.value.join(" ")),
        "take journalctl out of the command, and write the test as `steps:` -- the command, then \
         `journal:` with the unit and `contains:` with what its line holds: the test daemon reads \
         the unit's lines from before the command, once the machine has settled after it",
    ))
}

/// A kind with what it is held to beside it, and that beside it alone: a
/// `link` its `target`, a `disk` how much it has `free`, a `latency` how long
/// it takes `within` -- and a `package` the `version` it begins with, where
/// it says.
fn held_to(path: &str, test: &Test) -> Result<(), Error> {
    // And what holds them to it, beside them alone.
    let unwanted = [
        (
            VERSION,
            test.version.as_ref().map(at),
            test.package.is_none(),
            &[PACKAGE],
        ),
        (TO, test.to.as_ref().map(at), test.link.is_none(), &[LINK]),
        (
            FREE,
            test.free.as_ref().map(at),
            test.disk.is_none(),
            &[DISK],
        ),
        (
            WITHIN,
            test.within.as_ref().map(at),
            test.latency.is_none(),
            &[LATENCY],
        ),
    ];
    for (field, location, alone, kinds) in unwanted {
        if let (Some(location), true) = (location, alone) {
            return Err(another_kind(
                path,
                location,
                &format!("tests.{}", field.key),
                &either(kinds),
            ));
        }
    }
    for (kind, missing, field, expected, found, remedy) in [
        (
            test.link.as_ref(),
            test.to.is_none(),
            "tests.to",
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
    // A bound the prober cannot time past is none: as written such a test
    // holds wherever a connection is made at all, and turned round it can
    // never hold, since a connection slower than the wait is none.
    if let Some(within) = test
        .within
        .as_ref()
        .filter(|within| within.value.milliseconds() >= CONNECTION_WAITED_MS)
    {
        return Err(invalid(
            path,
            at(within),
            "tests.within",
            "a bound past the longest a connection is waited for",
            "a duration under 2s: the prober gives up on a connection after two seconds",
            within.value.to_string(),
            "write how long a connection may take, under 2s: 5ms. A port that is only to \
             answer at all is `port`",
        ));
    }
    Ok(())
}

/// The longest the prober waits for one connection a `latency` times, in
/// milliseconds: atomos-testd's `data/connected-within-ms`, which it compiles
/// in and the schema test of `within` holds this to.
const CONNECTION_WAITED_MS: u64 = 2_000;

/// What a kind asked from outside takes: the network it is asked from, an
/// address a name resolves to that is one, and a name to be authenticated
/// only where it is to resolve.
fn from_outside(path: &str, test: &Test) -> Result<(), Error> {
    let outside = test.kind().and_then(Kind::from_outside).is_none();
    // Where it is asked from: a network, or a machine of the project's.
    let (asker, asked_from) = match (&test.from, &test.by) {
        (Some(from), _) => ("tests.from", Some(at(from))),
        (None, machine) => ("tests.by", machine.as_ref().map(at)),
    };
    let asked_at = matches!(
        test.kind(),
        Some(
            Kind::Port(_)
                | Kind::Resolves(_)
                | Kind::Http(..)
                | Kind::Tls(_)
                | Kind::Reachable(_)
                | Kind::Encrypted(_)
                | Kind::Audit(_)
                | Kind::Latency(..)
        )
    );
    for (field, location, alone, kind) in [
        (
            asker,
            asked_from,
            outside,
            "a kind asked from outside".to_owned(),
        ),
        (
            "tests.network",
            test.network.as_ref().map(at),
            !asked_at,
            either(&[
                PORT, RESOLVES, HTTP, TLS, REACHABLE, ENCRYPTED, AUDIT, LATENCY,
            ]),
        ),
    ] {
        if let (Some(location), true) = (location, alone) {
            return Err(another_kind(path, location, field, &kind));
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
    if let Some(authenticated) = &test.authenticated
        && test.negated()
    {
        return Err(invalid(
            path,
            at(authenticated),
            "tests.authenticated",
            "a name asked to be authenticated and not to resolve",
            "authenticated beside a name that resolves; a forged name is asked with `not` alone",
            "authenticated beside not".to_owned(),
            "take authenticated out: a resolver that refuses a forged answer answers with no address",
        ));
    }
    answered_where_asked(path, test)
}

/// A test asked at the machine's address on one network from another, of a
/// kind that holds only on an answer from there: the machine's firewall drops
/// a packet for one of its addresses that arrives on another network's
/// interface, whatever the routes (`services:resolver_closed` claims it),
/// so no answer comes and the test could never hold -- a prober that hears
/// nothing fails a name, a page, a certificate, a handshake, an audit and a
/// connection's time either way round. Turned round, a port, the time and
/// the ports that answer hold on that silence, and stand: they are what the
/// firewall is asked. The mirror of `elsewhere`, where a route and an echo
/// are to cross the machine.
fn answered_where_asked(path: &str, test: &Test) -> Result<(), Error> {
    let (Some(from), Some(kind)) = (&test.from, test.kind()) else {
        return Ok(());
    };
    let not = test.negated();
    // Whether the kind holds only on an answer: the prober fails one it
    // hears nothing from either way round, but a port, the time and the
    // ports that answer, which, turned round, are to be met with silence.
    let (field, asked_at, answered_alone) = match (kind, &test.network) {
        (Kind::Ntp(network), _) => ("tests.ntp", network, !not),
        (Kind::Port(_), Some(network)) => ("tests.network", network, !not),
        (Kind::Reachable(ports), Some(network)) => {
            ("tests.network", network, !not && !ports.value.is_empty())
        }
        (
            Kind::Resolves(_)
            | Kind::Http(..)
            | Kind::Tls(_)
            | Kind::Encrypted(_)
            | Kind::Audit(_)
            | Kind::Latency(..),
            Some(network),
        ) => ("tests.network", network, true),
        _ => return Ok(()),
    };
    if asked_at.value == from.value || !answered_alone {
        return Ok(());
    }
    let written = if field == "tests.ntp" {
        format!("`ntp: {}`", from.value)
    } else {
        format!("`network: {}`, or no `network`", from.value)
    };
    Err(invalid(
        path,
        at(asked_at),
        field,
        "asked at the machine's address on one network from another, where no answer comes",
        &format!(
            "the network it is asked from, {}: the machine's own address there",
            from.value
        ),
        format!("{} from {}", asked_at.value, from.value),
        &format!(
            "ask it at the machine's address on {}: {written}. The firewall drops what \
             arrives on {} for the machine's address on {}, whatever the routes, so the test \
             could never hold",
            from.value, from.value, asked_at.value
        ),
    ))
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
