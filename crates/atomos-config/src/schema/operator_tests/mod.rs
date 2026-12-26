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

pub mod steps;

use atomos_yaml::Spanned;
use serde::Deserialize;

use self::steps::Step;
use super::at;
use super::firewall::{Protocol, parse_port};
use super::units::{Duration, Program, Size};
use crate::error::{Error, Location};
use crate::schema::registry::{self, Absence, Block, Described, Field};

/// How long a command or a page is given where its test says nothing: ten
/// seconds.
pub const TIMEOUT: u32 = 10;

/// The status a page is to be answered with where its test says nothing.
pub const STATUS: u16 = 200;

/// The method a page is asked with where its test says nothing.
pub const METHOD: &str = "GET";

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
    /// written, or `any`.
    #[serde(default)]
    pub dhcp: Option<Spanned<String>>,
    /// The ports that answer at the machine's address on `network`, asked from
    /// `from` -- of every TCP port, the UDP ones a scanner can tell, and
    /// DHCP's, asked as a client asks where `from` is `network` -- and no
    /// others: `[tcp/443]`, or `[]` for none.
    #[serde(default)]
    pub reachable: Option<Spanned<Vec<Spanned<String>>>>,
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
    /// A unit whose lines in the journal, since the machine started, are
    /// asked of: one holding `contains`, of `message_id`, at `severity` or
    /// more severe -- every one of those written, on one line.
    #[serde(default)]
    pub journal: Option<Spanned<String>>,
    /// Refused: a query of the machine's own PostgreSQL, which runs only
    /// through `CloudNativePG` in k3s (Q-362).
    #[serde(default)]
    pub postgres: super::removed::Removed<super::removed::Postgres>,
    /// Refused: a command's line in a unit's journal, which is a test's
    /// steps now -- the command, then a `journal` check (decision 0277 §2).
    #[serde(default)]
    pub logged_by: super::removed::Removed<super::removed::LoggedBy>,

    /// Beside `command`: the file on the machine the command writes its
    /// suite's report to -- JUnit's XML, CTRF or TAP, read by what the file
    /// is, never by its name -- each case of which is a result of its own,
    /// `tests:<name>/<case>` (decision 0277 §5, roadmap M3.153).
    #[serde(default)]
    pub report: Option<Spanned<String>>,

    /// What a `file`, a page or a unit's line in its `journal` holds: a
    /// line, or a part of one.
    #[serde(default)]
    pub contains: Option<Spanned<String>>,
    /// What a `sysctl` is set to, or what a node `json` selects is.
    #[serde(default)]
    pub value: Option<Spanned<String>>,
    /// The method a page is asked with (RFC 9110, section 9): `GET` where
    /// none is written.
    #[serde(default)]
    pub method: Option<Spanned<String>>,
    /// The file a page's request carries as its content: a path on the build
    /// machine, relative to the file that names it, or absolute. Read by
    /// `atomos test` when it tests the machine and handed to the prober
    /// alone, never put into the image (Q-146).
    #[serde(default)]
    pub body: Option<Spanned<String>>,
    /// A JSONPath query (RFC 9535) into a page's answer: it holds where it
    /// selects a node -- with `value`, a node that is that value.
    #[serde(default)]
    pub json: Option<Spanned<String>>,
    /// How long a `tls` certificate is to stay valid at least, from the
    /// moment it is asked: a duration in whole seconds, `30d`.
    #[serde(default)]
    pub valid_for: Option<Spanned<Duration>>,
    /// The identifier a `journal` line carries in its `MESSAGE_ID` field:
    /// 128 bits, as 32 hexadecimal digits in lower case, as systemd's
    /// catalogue writes them.
    #[serde(default)]
    pub message_id: Option<Spanned<String>>,
    /// The severity a `journal` line is at, or more severe -- RFC 5424's
    /// word, the journal's `PRIORITY` field: one of syslog's names, `emerg`, `alert`, `crit`, `err`, `warning`, `notice`, `info`,
    /// `debug`.
    #[serde(default)]
    pub severity: Option<Spanned<String>>,
    /// What a `package`'s version begins with.
    #[serde(default)]
    pub version: Option<Spanned<String>>,
    /// Where a `link` points, as it is written.
    #[serde(default)]
    pub to: Option<Spanned<String>>,
    /// How much a `disk` has free, at least: a size, `1GiB`.
    #[serde(default)]
    pub free: Option<Spanned<Size>>,
    /// How long a `latency` takes at most: a duration, `5ms`.
    #[serde(default)]
    pub within: Option<Spanned<Duration>>,
    /// The network a kind asked from outside is asked from: where the prober
    /// stands.
    #[serde(default)]
    pub from: Option<Spanned<String>>,
    /// In a project's tests, the machine of the project the test is asked
    /// by, of another (round 15): never in a machine's own file.
    #[serde(default)]
    pub by: Option<Spanned<String>>,
    /// The network whose address of the machine a kind asked from outside
    /// is asked at: `from`, where it names none. For a kind that holds only
    /// on an answer it is `from` itself -- a client reaches the machine at
    /// its address on its own network alone -- and another is refused
    /// (`answered_where_asked`): another network is for a `port` or
    /// `reachable` turned round, and `reachable: []`.
    #[serde(default)]
    pub network: Option<Spanned<String>>,
    /// An address a name `resolves` to, among those it is answered with.
    #[serde(default)]
    pub address: Option<Spanned<String>>,
    /// Whether the answer to a name `resolves` is to be authenticated: the
    /// resolver checked its signatures (DNSSEC) and says so.
    #[serde(default)]
    pub authenticated: Option<Spanned<bool>>,
    /// The status a page is answered with: 200 unless written.
    #[serde(default)]
    pub status: Option<Spanned<u16>>,
    /// Whether the claim holds: `false` turns the kind round -- the file not
    /// there, the unit not active. Unwritten, it holds.
    #[serde(default)]
    pub holds: Option<Spanned<bool>>,
    /// A command's or a page's time limit: `30s`, `2min`.
    #[serde(default)]
    pub timeout: Option<Spanned<Duration>>,
    /// In a project's tests, the machine of the project it is a test of
    /// (round 15): never in a machine's own file, whose tests are its own.
    #[serde(default)]
    pub on: Option<Spanned<String>>,

    /// The files it places on the machine just before it is asked, and
    /// removes after it (roadmap M3.151): none unless written.
    #[serde(default)]
    pub files: Vec<TestFile>,

    /// What it asks instead of one kind (decision 0277 §3, roadmap M3.152):
    /// checks and acts, one after the other, in a world of the test's own.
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
            report,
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
                report,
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
                Some(report),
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
                None, None, None, None, None, None, None, None, None, None, None, None, None,
            ),
        };
        &Block {
            name: "Test",
            help: "One test.",
            closed: true,
            fields: &[
                Field::of(
                    name,
                    "name",
                    registry::Kind::Identity,
                    Absence::Refused("the test's name, which its claim carries"),
                    "What it is called: its claim is `tests:<name>`.",
                ),
                Field::of(
                    command,
                    "command",
                    registry::Kind::Fact,
                    Absence::Nothing("none: a kind of test, one of which each test writes"),
                    "A program and its arguments, run on the machine with no shell: the test holds \
                        where it ends with 0.",
                ),
                Field::of(
                    file,
                    "file",
                    registry::Kind::Fact,
                    Absence::Nothing("none: a kind of test, one of which each test writes"),
                    "A file that is there -- holding `contains`, where it says.",
                ),
                Field::of(
                    directory,
                    "directory",
                    registry::Kind::Fact,
                    Absence::Nothing("none: a kind of test, one of which each test writes"),
                    "A directory that is there.",
                ),
                Field::of(
                    mount,
                    "mount",
                    registry::Kind::Fact,
                    Absence::Nothing("none: a kind of test, one of which each test writes"),
                    "A path something is mounted on.",
                ),
                Field::of(
                    unit,
                    "unit",
                    registry::Kind::Fact,
                    Absence::Nothing("none: a kind of test, one of which each test writes"),
                    "A unit that is active.",
                ),
                Field::of(
                    process,
                    "process",
                    registry::Kind::Fact,
                    Absence::Nothing("none: a kind of test, one of which each test writes"),
                    "A process running, by the name the kernel gives it (`comm`).",
                ),
                Field::of(
                    sysctl,
                    "sysctl",
                    registry::Kind::Fact,
                    Absence::Nothing("none: a kind of test, one of which each test writes"),
                    "A kernel setting, by its `sysctl` name, holding `value`.",
                ),
                Field::of(
                    kernel,
                    "kernel",
                    registry::Kind::Fact,
                    Absence::Nothing("none: a kind of test, one of which each test writes"),
                    "A kernel module that is loaded.",
                ),
                Field::of(
                    user,
                    "user",
                    registry::Kind::Fact,
                    Absence::Nothing("none: a kind of test, one of which each test writes"),
                    "An account the machine knows.",
                ),
                Field::of(
                    group,
                    "group",
                    registry::Kind::Fact,
                    Absence::Nothing("none: a kind of test, one of which each test writes"),
                    "A group the machine knows (Q-254).",
                ),
                Field::of(
                    package,
                    "package",
                    registry::Kind::Fact,
                    Absence::Nothing("none: a kind of test, one of which each test writes"),
                    "A package of Debian's installed -- of a `version` beginning so, where it says \
                        (Q-254).",
                ),
                Field::of(
                    link,
                    "link",
                    registry::Kind::Fact,
                    Absence::Nothing("none: a kind of test, one of which each test writes"),
                    "A path that is a symbolic link to `target` (Q-254).",
                ),
                Field::of(
                    listening,
                    "listening",
                    registry::Kind::Fact,
                    Absence::Nothing("none: a kind of test, one of which each test writes"),
                    "A port something on the machine listens on, `tcp/22` -- asked of the machine \
                        itself, whatever the firewall lets through (Q-254).",
                ),
                Field::of(
                    memory,
                    "memory",
                    registry::Kind::Fact,
                    Absence::Nothing("none: a kind of test, one of which each test writes"),
                    "Memory the machine has available, at least (Q-256): a size, `256MiB`.",
                ),
                Field::of(
                    disk,
                    "disk",
                    registry::Kind::Fact,
                    Absence::Nothing("none: a kind of test, one of which each test writes"),
                    "A path on a filesystem with `free` space on it, at least (Q-256).",
                ),
                Field::of(
                    port,
                    "port",
                    registry::Kind::Fact,
                    Absence::Nothing("none: a kind of test, one of which each test writes"),
                    "A port of the machine's that answers, `tcp/22`, asked from `from` -- or, \
                        beside `route`, the port a route is asked on.",
                ),
                Field::of(
                    route,
                    "route",
                    registry::Kind::Fact,
                    Absence::Nothing("none: a kind of test, one of which each test writes"),
                    "A network that what is sent from `from` reaches, through the machine.",
                ),
                Field::of(
                    ping,
                    "ping",
                    registry::Kind::Fact,
                    Absence::Nothing("none: a kind of test, one of which each test writes"),
                    "A network a host on which answers an echo sent from `from`, through the \
                        machine.",
                ),
                Field::of(
                    resolves,
                    "resolves",
                    registry::Kind::Fact,
                    Absence::Nothing("none: a kind of test, one of which each test writes"),
                    "A name the machine's resolver answers with an address, asked from `from` at \
                        its address on `network`.",
                ),
                Field::of(
                    http,
                    "http",
                    registry::Kind::Fact,
                    Absence::Nothing("none: a kind of test, one of which each test writes"),
                    "A page, by its URL, that the machine answers with `status` -- holding \
                        `contains`, where it says -- asked from `from` at its address on \
                        `network`.",
                ),
                Field::of(
                    tls,
                    "tls",
                    registry::Kind::Fact,
                    Absence::Nothing("none: a kind of test, one of which each test writes"),
                    "A name the machine serves a certificate for that the world or the instance \
                        trusts -- on 443, or on the port after a colon -- asked from `from` at its \
                        address on `network`.",
                ),
                Field::of(
                    ntp,
                    "ntp",
                    registry::Kind::Fact,
                    Absence::Nothing("none: a kind of test, one of which each test writes"),
                    "The network at whose address of the machine its clock answers a time request \
                        sent from `from`.",
                ),
                Field::of(
                    dhcp,
                    "dhcp",
                    registry::Kind::Fact,
                    Absence::Nothing("none: a kind of test, one of which each test writes"),
                    "Where an address the machine hands a client on `from` is: a run of addresses, \
                        `192.168.10.100-192.168.10.200`, as a network's `dhcp` is written, or \
                        `any`.",
                ),
                Field::of(
                    reachable,
                    "reachable",
                    registry::Kind::Fact,
                    Absence::Nothing("none: a kind of test, one of which each test writes"),
                    "The ports that answer at the machine's address on `network`, asked from \
                        `from` -- of every TCP port, the UDP ones a scanner can tell, and DHCP's, \
                        asked as a client asks where `from` is `network` -- and no others: \
                        `[tcp/443]`, or `[]` for none.",
                ),
                Field::of(
                    encrypted,
                    "encrypted",
                    registry::Kind::Fact,
                    Absence::Nothing("none: a kind of test, one of which each test writes"),
                    "A TCP port that speaks TLS, `tcp/443`, asked from `from` at `network`.",
                ),
                Field::of(
                    audit,
                    "audit",
                    registry::Kind::Fact,
                    Absence::Nothing("none: a kind of test, one of which each test writes"),
                    "What an auditor finds nothing weak in, asked from `from` at `network`: `ssh`, \
                        the SSH server, or a TLS server by its name, on 443.",
                ),
                Field::of(
                    latency,
                    "latency",
                    registry::Kind::Fact,
                    Absence::Nothing("none: a kind of test, one of which each test writes"),
                    "A TCP port of the machine's that answers `within` a time, asked from `from` \
                        at its address on `network` (Q-256): the time a connection takes to be \
                        made, the middle of five.",
                ),
                Field::of(
                    journal,
                    "journal",
                    registry::Kind::Fact,
                    Absence::Nothing("none: a kind of test, one of which each test writes"),
                    "A unit whose lines in the journal, since the machine started, are asked of: \
                        one holding `contains`, of `message_id`, at `severity` or more severe -- \
                        every one of those written, on one line.",
                ),
                Field::of(
                    postgres,
                    "postgres",
                    registry::Kind::Removed,
                    Absence::Nothing(
                        "none: refused wherever it is written -- the query of a machine's own \
                            PostgreSQL went with the native module (Q-362)",
                    ),
                    "Refused: a query of the machine's own PostgreSQL, which runs only through \
                        `CloudNativePG` in k3s (Q-362).",
                ),
                Field::of(
                    logged_by,
                    "logged_by",
                    registry::Kind::Removed,
                    Absence::Nothing(
                        "none: refused wherever it is written -- a command and the line a unit \
                            logs after it are a test's steps (decision 0277 \u{a7}2-\u{a7}3)",
                    ),
                    "Refused: the unit whose line after a command a test waited for, which a \
                        test's steps say now -- the command, then a `journal` step with \
                        `contains` (decision 0277 \u{a7}2-\u{a7}3).",
                ),
                Field::of(
                    report,
                    "report",
                    registry::Kind::Fact,
                    Absence::Nothing(
                        "none: the command's own outcome is the test's; beside `command`, the file \
                            its suite reports to, an absolute path where a program writes, refused \
                            beside `holds: false` and `logged_by`",
                    ),
                    "Beside `command`: the file on the machine the command writes its suite's \
                        report to -- JUnit's XML, CTRF or TAP, read by what the file is, never by \
                        its name -- each case of which is a result of its own, \
                        `tests:<name>/<case>` (decision 0277 \u{a7}5, roadmap M3.153).",
                ),
                Field::of(
                    contains,
                    "contains",
                    registry::Kind::Fact,
                    Absence::Nothing("none: whatever the answer holds"),
                    "What a `file`, a page or a line `logged_by` a unit holds: a line, or a part \
                        of one.",
                ),
                Field::of(
                    value,
                    "value",
                    registry::Kind::Fact,
                    Absence::Nothing(
                        "none; beside `sysctl`, which needs it, refused without; beside `json`, any \
                            node the query selects",
                    ),
                    "What a `sysctl` is set to, or what a node `json` selects is.",
                ),
                Field::of(
                    method,
                    "method",
                    registry::Kind::Fact,
                    Absence::Filled("GET: the request curl sends, a page asked for"),
                    "The method a page is asked with (RFC 9110, section 9): `GET` where none is \
                        written.",
                ),
                Field::of(
                    body,
                    "body",
                    registry::Kind::Fact,
                    Absence::Nothing(
                        "none: the request carries no content; beside `http` with a method whose \
                            request carries one, a file on the build machine relative to the file \
                            that names it, read by `atomos test` and never put into the image",
                    ),
                    "The file a page's request carries as its content: a path on the build \
                        machine, relative to the file that names it, or absolute. Read by `atomos \
                        test` when it tests the machine and handed to the prober alone, never put \
                        into the image (Q-146).",
                ),
                Field::of(
                    json,
                    "json",
                    registry::Kind::Fact,
                    Absence::Nothing(
                        "none: whatever the answer holds; beside `http`, an RFC 9535 JSONPath query \
                            that selects a node of the answer, its patterns RFC 9485 I-Regexps; \
                            refused beside `contains`, and with a pattern no text matches",
                    ),
                    "A JSONPath query (RFC 9535) into a page's answer: it holds where it selects a \
                        node -- with `value`, a node that is that value.",
                ),
                Field::of(
                    valid_for,
                    "valid_for",
                    registry::Kind::Fact,
                    Absence::Nothing(
                        "none: valid now; beside `tls`, how long the certificate stays valid at \
                            least, from the moment it is asked",
                    ),
                    "How long a `tls` certificate is to stay valid at least, from the moment it is \
                        asked: a duration in whole seconds, `30d`.",
                ),
                Field::of(
                    message_id,
                    "message_id",
                    registry::Kind::Fact,
                    Absence::Nothing(
                        "none: a line with any message identifier; beside `journal`, the one its \
                            line carries",
                    ),
                    "The identifier a `journal` line carries in its `MESSAGE_ID` field: 128 bits, \
                        as 32 hexadecimal digits in lower case, as systemd's catalogue writes \
                        them.",
                ),
                Field::of(
                    severity,
                    "severity",
                    registry::Kind::Fact,
                    Absence::Nothing(
                        "none: a line of any severity; beside `journal`, the least severe its line \
                            is of",
                    ),
                    "The severity a `journal` line is at, or more severe -- RFC 5424's word, the \
                        journal's `PRIORITY` field: one of syslog's names, `emerg`, `alert`, \
                        `crit`, `err`, `warning`, `notice`, `info`, `debug`.",
                ),
                Field::of(
                    version,
                    "version",
                    registry::Kind::Fact,
                    Absence::Nothing("none: any version installed"),
                    "What a `package`'s version begins with.",
                ),
                Field::of(
                    to,
                    "to",
                    registry::Kind::Fact,
                    Absence::Nothing("none; beside `link`, which needs it, refused without"),
                    "Where a `link` points, as it is written.",
                ),
                Field::of(
                    free,
                    "free",
                    registry::Kind::Fact,
                    Absence::Nothing("none; beside `disk`, which needs it, refused without"),
                    "How much a `disk` has free, at least: a size, `1GiB`.",
                ),
                Field::of(
                    within,
                    "within",
                    registry::Kind::Fact,
                    Absence::Nothing("none; beside `latency`, which needs it, refused without"),
                    "How long a `latency` takes at most: a duration, `5ms`.",
                ),
                Field::of(
                    from,
                    "from",
                    registry::Kind::Fact,
                    Absence::Nothing(
                        "none; with a kind asked from outside, which needs it, refused without",
                    ),
                    "The network a kind asked from outside is asked from: where the prober stands.",
                ),
                Field::of(
                    by,
                    "by",
                    registry::Kind::Fact,
                    Absence::Nothing("none: the test is asked as a client of `from` asks"),
                    "In a project's tests, the machine of the project the test is asked by, of \
                        another (round 15): never in a machine's own file.",
                ),
                Field::of(
                    network,
                    "network",
                    registry::Kind::Fact,
                    Absence::Filled("on `from`"),
                    "The network whose address of the machine a `port`, a name or a page is asked \
                        at: `from`, where it names none.",
                ),
                Field::of(
                    address,
                    "address",
                    registry::Kind::Fact,
                    Absence::Nothing("none: any address it is answered with"),
                    "An address a name `resolves` to, among those it is answered with.",
                ),
                Field::of(
                    authenticated,
                    "authenticated",
                    registry::Kind::Fact,
                    Absence::Filled("false: any answer, authenticated or not"),
                    "Whether the answer to a name `resolves` is to be authenticated: the resolver \
                        checked its signatures (DNSSEC) and says so.",
                ),
                Field::of(
                    status,
                    "status",
                    registry::Kind::Fact,
                    Absence::Filled("200"),
                    "The status a page is answered with: 200 unless written.",
                ),
                Field::of(
                    holds,
                    "holds",
                    registry::Kind::Fact,
                    Absence::Filled("true"),
                    "Whether the claim holds: `false` turns the kind round -- the file not there, \
                        the unit not active. Unwritten, it holds.",
                ),
                Field::of(
                    timeout,
                    "timeout",
                    registry::Kind::Tool,
                    Absence::Limit("10s"),
                    "A command's or a page's time limit: `30s`, `2min`.",
                ),
                Field::of(
                    on,
                    "on",
                    registry::Kind::Fact,
                    Absence::Nothing("none: the test is of the machine whose file writes it"),
                    "In a project's tests, the machine of the project it is a test of (round 15): \
                        never in a machine's own file, whose tests are its own.",
                ),
                Field::of(
                    files,
                    "files",
                    registry::Kind::List,
                    Absence::Nothing("none: the test places no file"),
                    "The files it places on the machine just before it is asked, and removes after \
                        it (roadmap M3.151): none unless written.",
                ),
                Field::of(
                    steps,
                    "steps",
                    registry::Kind::List,
                    Absence::Nothing("none: the test is one check, of the kind it writes"),
                    "Its steps, in place of one kind (decision 0277 \u{a7}3, roadmap M3.152): \
                        each a check written as a test is, or an act -- `restart`, `disturb`, \
                        `upgrade` --, done one after the other, and each claimed by itself, \
                        `tests:<name>/<number>`.",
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
    /// Source path on the build machine, relative to the file that names
    /// it: the machine's, or the project's for a test the project writes.
    pub from: Spanned<String>,

    /// Absolute path on the machine it is placed at.
    pub to: Spanned<String>,

    /// Permission bits, octal and quoted: `"0644"`, as a copy's. Absent
    /// means Git's -- `0644`, or `0755` where the source's owner may
    /// execute it -- and is required for an absolute `from`.
    #[serde(default)]
    pub mode: Option<Spanned<super::files::Mode>>,

    /// Owning user, by name, as a copy's. Absent means `root`.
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
            help: "A file a test places on the machine just before it is asked, and removes after \
                it (roadmap M3.151, decision 0277 \u{a7}4): an entry of the `files` block's shape \
                -- each of its four fields the same value, read by the same reader -- and nothing \
                else of that block's: a test places one file, of its owner and root's group, and \
                never one atomos writes.",
            closed: true,
            fields: &[
                Field::of(
                    from,
                    "from",
                    registry::Kind::Fact,
                    Absence::Refused("the file the test places; nothing else says it"),
                    "Source path on the build machine, relative to the file that names it: the \
                        machine's, or the project's for a test the project writes.",
                ),
                Field::of(
                    to,
                    "to",
                    registry::Kind::Fact,
                    Absence::Refused("where the test places it; nothing else says it"),
                    "Absolute path on the machine it is placed at.",
                ),
                Field::of(
                    mode,
                    "mode",
                    registry::Kind::Fact,
                    Absence::Derived(
                        "derived: Git's, 0644, or 0755 where the source's owner may execute it; \
                            refused without for an absolute `from`",
                    ),
                    "Permission bits, octal and quoted: `\"0644\"`, as a copy's. Absent means \
                        Git's -- `0644`, or `0755` where the source's owner may execute it -- and \
                        is required for an absolute `from`.",
                ),
                Field::of(
                    owner,
                    "owner",
                    registry::Kind::Fact,
                    Absence::Filled("root"),
                    "Owning user, by name, as a copy's. Absent means `root`.",
                ),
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
    Http(&'a Spanned<String>, Option<&'a Spanned<String>>),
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
        match self {
            Self::Port(port) => Some(("port", at(port))),
            Self::Route(to, _) => Some(("route", at(to))),
            Self::Ping(to) => Some(("ping", at(to))),
            Self::Resolves(name) => Some(("resolves", at(name))),
            Self::Http(url, _) => Some(("http", at(url))),
            Self::Tls(site) => Some(("tls", at(site))),
            Self::Ntp(network) => Some(("ntp", at(network))),
            Self::Dhcp(within) => Some(("dhcp", at(within))),
            Self::Reachable(ports) => Some(("reachable", at(ports))),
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
            | Self::Journal(_) => None,
        }
    }

    /// The key it is written under: `file`, `http`, `journal`.
    #[must_use]
    pub fn key(self) -> &'static str {
        match self {
            Self::Command(_) => "command",
            Self::File(..) => "file",
            Self::Directory(_) => "directory",
            Self::Mount(_) => "mount",
            Self::Unit(_) => "unit",
            Self::Process(_) => "process",
            Self::Sysctl(..) => "sysctl",
            Self::Kernel(_) => "kernel",
            Self::User(_) => "user",
            Self::Group(_) => "group",
            Self::Package(..) => "package",
            Self::Link(..) => "link",
            Self::Listening(_) => "listening",
            Self::Memory(_) => "memory",
            Self::Disk(..) => "disk",
            Self::Port(_) => "port",
            Self::Route(..) => "route",
            Self::Ping(_) => "ping",
            Self::Resolves(_) => "resolves",
            Self::Http(..) => "http",
            Self::Tls(_) => "tls",
            Self::Ntp(_) => "ntp",
            Self::Dhcp(_) => "dhcp",
            Self::Reachable(_) => "reachable",
            Self::Encrypted(_) => "encrypted",
            Self::Audit(_) => "audit",
            Self::Latency(..) => "latency",
            Self::Journal(_) => "journal",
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
            &self.http,
            &self.tls,
            &self.ntp,
            &self.dhcp,
            &self.encrypted,
            &self.audit,
            &self.latency,
            &self.journal,
            &self.report,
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
        self.status.as_ref().map_or(STATUS, |status| status.value)
    }

    /// The method a page is asked with: `GET` where none is written, the
    /// tool's own behaviour (rules.md, "Defaults and absence").
    #[must_use]
    pub fn method_or_default(&self) -> &str {
        self.method
            .as_ref()
            .map_or(METHOD, |method| method.value.as_str())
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

/// The kinds a test or a check among its steps writes one of.
pub(crate) const KINDS: &str = "command, file, directory, mount, unit, process, sysctl, kernel, \
                                user, group, package, link, listening, memory, disk, port, route, \
                                ping, resolves, http, tls, ntp, dhcp, reachable, encrypted, audit, \
                                latency, journal";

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
            &format!("one of {KINDS}; or steps, each one of them or an act"),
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
    let open = [
        ("tests.http", &test.http),
        ("tests.resolves", &test.resolves),
        ("tests.file", &test.file),
    ]
    .into_iter()
    .filter_map(|(field, text)| Some((field, text.as_ref()?)))
    .find_map(|(field, text)| Some((field, at(text), open_part(&text.value)?)));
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

/// Whether `value` is a name DNS has: a host name's text by DNS's one rule
/// ([`atomos_dns::name::host`]), a dot at its end or none.
fn named(value: &str) -> bool {
    atomos_dns::name::host(value.strip_suffix('.').unwrap_or(value)).is_ok()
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
fn unwanted(test: &Test) -> [(&'static str, Option<Location>, bool, &'static str); 13] {
    [
        (
            "tests.report",
            test.report.as_ref().map(at),
            test.command.is_none(),
            "command",
        ),
        (
            "tests.contains",
            test.contains.as_ref().map(at),
            test.file.is_none() && test.http.is_none() && test.journal.is_none(),
            "file, http or journal",
        ),
        (
            "tests.value",
            test.value.as_ref().map(at),
            test.sysctl.is_none() && test.json.is_none(),
            "sysctl or json",
        ),
        (
            "tests.method",
            test.method.as_ref().map(at),
            test.http.is_none(),
            "http",
        ),
        (
            "tests.body",
            test.body.as_ref().map(at),
            test.http.is_none(),
            "http",
        ),
        (
            "tests.json",
            test.json.as_ref().map(at),
            test.http.is_none(),
            "http",
        ),
        (
            "tests.valid_for",
            test.valid_for.as_ref().map(at),
            test.tls.is_none(),
            "tls",
        ),
        (
            "tests.message_id",
            test.message_id.as_ref().map(at),
            test.journal.is_none(),
            "journal",
        ),
        (
            "tests.severity",
            test.severity.as_ref().map(at),
            test.journal.is_none(),
            "journal",
        ),
        (
            "tests.timeout",
            test.timeout.as_ref().map(at),
            test.command.is_none() && test.http.is_none(),
            "command or http",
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
            "tests.authenticated",
            test.authenticated.as_ref().map(at),
            test.resolves.is_none(),
            "resolves",
        ),
    ]
}

/// What a kind takes beside it, and nothing another kind does.
fn beside(path: &str, test: &Test) -> Result<(), Error> {
    for (field, location, alone, kind) in unwanted(test) {
        if let (Some(location), true) = (location, alone) {
            return Err(another_kind(path, location, field, kind));
        }
    }
    from_outside(path, test)?;
    no_journal_read(path, test)?;
    reported(path, test)?;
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

/// A suite's report (`report`, decision 0277 §5): a file on the machine,
/// by its absolute path, in a place a program writes -- never the system
/// the image verifies or the kernel's own file systems ([`UNPLACEABLE`]);
/// and beside a command whose own end is its verdict alone: never turned
/// round, where every case of the suite says its own outcome.
fn reported(path: &str, test: &Test) -> Result<(), Error> {
    let Some(report) = &test.report else {
        return Ok(());
    };
    absolute(path, report, "tests.report")?;
    if let Some((_, problem, why)) = UNPLACEABLE
        .iter()
        .find(|(places, ..)| places.iter().any(|place| within(&report.value, place)))
    {
        return Err(invalid(
            path,
            at(report),
            "tests.report",
            problem,
            "a file the suite writes, in a place a program writes: /var/tmp/suite.xml",
            format!("{:?}", report.value),
            why,
        ));
    }
    if let Some(location) = test.holds.as_ref().filter(|holds| !holds.value).map(at) {
        return Err(invalid(
            path,
            location,
            "tests.holds",
            "a suite's report turned round",
            "report beside a command that holds",
            "tests.holds beside report".to_owned(),
            "every case of the suite says its own outcome, and a suite that is to fail says \
             nothing of which case: take `holds: false` out",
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
            "tests.version",
            test.version.as_ref().map(at),
            test.package.is_none(),
            "package",
        ),
        (
            "tests.to",
            test.to.as_ref().map(at),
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
        (asker, asked_from, outside, "a kind asked from outside"),
        (
            "tests.network",
            test.network.as_ref().map(at),
            !asked_at,
            "port, resolves, http, tls, reachable, encrypted, audit or latency",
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
