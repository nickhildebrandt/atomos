// SPDX-License-Identifier: Apache-2.0

//! A test's steps (decision 0277 §3, roadmap M3.152): a list in place of one
//! kind, each item a check or an act, done one after the other in a world
//! of the test's own.
//!
//! A check reads exactly as a test does but for what is the test's own --
//! its `name`, the machine it is `on` or asked `by`, and its `steps` -- and
//! [`Step::check`] makes it the test it reads as, field by field: a field a
//! test gains and a step does not is a compile error there, so that one
//! shape is written in two places and held to one by the compiler. Its
//! claim is `tests:<name>/<number>`, a step counted from one, and it is
//! answered as the test it reads as would be, once.
//!
//! An act is a key of its own: `restart`, a unit restarted as `systemctl
//! restart` does it; `disturb`, one of the disturbances `atomos test` does to
//! every machine, done once, by the word `--leave-out` names it by; and
//! `upgrade`, the machine or workload upgraded, which is atomos Migrations'
//! rehearsal (decision 0277 §8, roadmap M3.158) and not built yet. A
//! `command`, and an `http` whose method is not safe (RFC 9110, section
//! 9.2.1), is an act too: it changes the machine, and its own answer must
//! hold. After an act the machine settles before the next step is asked --
//! the claims atomos derived asked again until they hold, within five
//! minutes, as after a disturbance -- and each check is then asked once,
//! never again (F2 (b), Q-186).

use atomos_yaml::Spanned;
use serde::Deserialize;

use super::{Test, TestFile, invalid};
use crate::error::{Error, Location};
use crate::schema::at;
use crate::schema::registry::{self, Absence, Block, Described, Field};
use crate::schema::units::{Duration, Program, Size};

/// The disturbances a step does once, by the words `atomos test
/// --leave-out` names them by (the manual's "How a machine is tested", "Disturbing the
/// machine"): each the act
/// the run does to every machine, and the rounds after it.
pub const DISTURBANCES: [&str; 13] = [
    "time", "delay", "loss", "cables", "provider", "air", "uplink", "dhcp", "dns", "disk",
    "member", "reset", "reboot",
];

/// The methods a request asks with that change nothing on the server (RFC
/// 9110, section 9.2.1): a page asked with one of them is a check, and with
/// any other an act.
pub const SAFE_METHODS: [&str; 4] = ["GET", "HEAD", "OPTIONS", "TRACE"];

/// One step of a test's: a check, written as a test is but for the test's
/// own name, machine and steps, or an act. Each field is a test's of the
/// same name ([`Test`]), but the acts.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Step {
    /// An act: the unit restarted, as `systemctl restart` restarts it.
    #[serde(default)]
    pub restart: Option<Spanned<String>>,
    /// An act: one disturbance done to the machine, by the word `atomos
    /// test --leave-out` names it by ([`DISTURBANCES`]).
    #[serde(default)]
    pub disturb: Option<Spanned<String>>,
    /// An act: the machine or workload upgraded to this build -- atomos
    /// Migrations' rehearsal (decision 0277 §8), not built yet (roadmap
    /// M3.158).
    #[serde(default)]
    pub upgrade: Option<Spanned<String>>,

    /// As a test's [`Test::command`].
    #[serde(default)]
    pub command: Option<Spanned<Program>>,
    /// As a test's [`Test::file`].
    #[serde(default)]
    pub file: Option<Spanned<String>>,
    /// As a test's [`Test::directory`].
    #[serde(default)]
    pub directory: Option<Spanned<String>>,
    /// As a test's [`Test::mount`].
    #[serde(default)]
    pub mount: Option<Spanned<String>>,
    /// As a test's [`Test::unit`].
    #[serde(default)]
    pub unit: Option<Spanned<String>>,
    /// As a test's [`Test::process`].
    #[serde(default)]
    pub process: Option<Spanned<String>>,
    /// As a test's [`Test::sysctl`].
    #[serde(default)]
    pub sysctl: Option<Spanned<String>>,
    /// As a test's [`Test::kernel`].
    #[serde(default)]
    pub kernel: Option<Spanned<String>>,
    /// As a test's [`Test::user`].
    #[serde(default)]
    pub user: Option<Spanned<String>>,
    /// As a test's [`Test::group`].
    #[serde(default)]
    pub group: Option<Spanned<String>>,
    /// As a test's [`Test::package`].
    #[serde(default)]
    pub package: Option<Spanned<String>>,
    /// As a test's [`Test::link`].
    #[serde(default)]
    pub link: Option<Spanned<String>>,
    /// As a test's [`Test::listening`].
    #[serde(default)]
    pub listening: Option<Spanned<String>>,
    /// As a test's [`Test::memory`].
    #[serde(default)]
    pub memory: Option<Spanned<Size>>,
    /// As a test's [`Test::disk`].
    #[serde(default)]
    pub disk: Option<Spanned<String>>,
    /// As a test's [`Test::port`].
    #[serde(default)]
    pub port: Option<Spanned<String>>,
    /// As a test's [`Test::route`].
    #[serde(default)]
    pub route: Option<Spanned<String>>,
    /// As a test's [`Test::ping`].
    #[serde(default)]
    pub ping: Option<Spanned<String>>,
    /// As a test's [`Test::resolves`].
    #[serde(default)]
    pub resolves: Option<Spanned<String>>,
    /// As a test's [`Test::http`].
    #[serde(default)]
    pub http: Option<Spanned<String>>,
    /// As a test's [`Test::tls`].
    #[serde(default)]
    pub tls: Option<Spanned<String>>,
    /// As a test's [`Test::ntp`].
    #[serde(default)]
    pub ntp: Option<Spanned<String>>,
    /// As a test's [`Test::dhcp`].
    #[serde(default)]
    pub dhcp: Option<Spanned<String>>,
    /// As a test's [`Test::reachable`].
    #[serde(default)]
    pub reachable: Option<Spanned<Vec<Spanned<String>>>>,
    /// As a test's [`Test::encrypted`].
    #[serde(default)]
    pub encrypted: Option<Spanned<String>>,
    /// As a test's [`Test::audit`].
    #[serde(default)]
    pub audit: Option<Spanned<String>>,
    /// As a test's [`Test::latency`].
    #[serde(default)]
    pub latency: Option<Spanned<String>>,
    /// As a test's [`Test::journal`]: after an act, the unit's lines since
    /// just before the act, rather than since the machine started.
    #[serde(default)]
    pub journal: Option<Spanned<String>>,
    /// Refused, as a test's [`Test::logged_by`]: written as steps, it is the
    /// `command` step and a `journal` step after it.
    #[serde(default)]
    pub logged_by: crate::schema::removed::Removed<crate::schema::removed::LoggedBy>,

    /// As a test's [`Test::report`]: beside the step's `command`, each case
    /// of the suite a result of its own under the step's claim.
    #[serde(default)]
    pub report: Option<Spanned<String>>,

    /// As a test's [`Test::contains`].
    #[serde(default)]
    pub contains: Option<Spanned<String>>,
    /// As a test's [`Test::value`].
    #[serde(default)]
    pub value: Option<Spanned<String>>,
    /// As a test's [`Test::method`].
    #[serde(default)]
    pub method: Option<Spanned<String>>,
    /// As a test's [`Test::body`].
    #[serde(default)]
    pub body: Option<Spanned<String>>,
    /// As a test's [`Test::json`].
    #[serde(default)]
    pub json: Option<Spanned<String>>,
    /// As a test's [`Test::valid_for`].
    #[serde(default)]
    pub valid_for: Option<Spanned<Duration>>,
    /// As a test's [`Test::message_id`].
    #[serde(default)]
    pub message_id: Option<Spanned<String>>,
    /// As a test's [`Test::severity`].
    #[serde(default)]
    pub severity: Option<Spanned<String>>,
    /// As a test's [`Test::version`].
    #[serde(default)]
    pub version: Option<Spanned<String>>,
    /// As a test's [`Test::to`].
    #[serde(default)]
    pub to: Option<Spanned<String>>,
    /// As a test's [`Test::free`].
    #[serde(default)]
    pub free: Option<Spanned<Size>>,
    /// As a test's [`Test::within`].
    #[serde(default)]
    pub within: Option<Spanned<Duration>>,
    /// As a test's [`Test::from`].
    #[serde(default)]
    pub from: Option<Spanned<String>>,
    /// As a test's [`Test::network`].
    #[serde(default)]
    pub network: Option<Spanned<String>>,
    /// As a test's [`Test::address`].
    #[serde(default)]
    pub address: Option<Spanned<String>>,
    /// As a test's [`Test::authenticated`].
    #[serde(default)]
    pub authenticated: Option<Spanned<bool>>,
    /// As a test's [`Test::status`].
    #[serde(default)]
    pub status: Option<Spanned<u16>>,
    /// As a test's [`Test::holds`].
    #[serde(default)]
    pub holds: Option<Spanned<bool>>,
    /// As a test's [`Test::timeout`].
    #[serde(default)]
    pub timeout: Option<Spanned<Duration>>,
    /// As a test's [`Test::files`]: placed just before this step is asked,
    /// and removed after it.
    #[serde(default)]
    pub files: Vec<TestFile>,
}

impl Described for Step {
    const BLOCK: &'static Block = {
        let (
            restart,
            disturb,
            upgrade,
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
            network,
            address,
            authenticated,
            status,
            holds,
            timeout,
            files,
        ) = match None::<&Self> {
            Some(Self {
                restart,
                disturb,
                upgrade,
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
                network,
                address,
                authenticated,
                status,
                holds,
                timeout,
                files,
            }) => (
                Some(restart),
                Some(disturb),
                Some(upgrade),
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
                Some(network),
                Some(address),
                Some(authenticated),
                Some(status),
                Some(holds),
                Some(timeout),
                Some(files),
            ),
            None => (
                None, None, None, None, None, None, None, None, None, None, None, None, None, None,
                None, None, None, None, None, None, None, None, None, None, None, None, None, None,
                None, None, None, None, None, None, None, None, None, None, None, None, None, None,
                None, None, None, None, None, None, None, None, None, None, None,
            ),
        };
        &Block {
            name: "Step",
            help: "One step of a test's: a check, written as a test is but for the test's \
                own name, machine and steps, or an act -- `restart`, `disturb`, `upgrade` \
                (decision 0277 \u{a7}3).",
            closed: true,
            fields: &[
                Field::of(
                    restart,
                    "restart",
                    registry::Kind::Fact,
                    Absence::Nothing("none: no unit is restarted"),
                    "An act: the unit restarted, as `systemctl restart` restarts it.",
                ),
                Field::of(
                    disturb,
                    "disturb",
                    registry::Kind::Fact,
                    Absence::Nothing("none: no disturbance is done"),
                    "An act: one disturbance done to the machine, by the word `atomos test \
                        --leave-out` names it by.",
                ),
                Field::of(
                    upgrade,
                    "upgrade",
                    registry::Kind::Fact,
                    Absence::Nothing("none: nothing is upgraded"),
                    "An act: the machine or workload upgraded to this build -- atomos Migrations' \
                        rehearsal (decision 0277 \u{a7}8), not built yet (roadmap M3.158).",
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
                    files,
                    "files",
                    registry::Kind::List,
                    Absence::Nothing("none: the test places no file"),
                    "The files it places on the machine just before it is asked, and removes after \
                        it (roadmap M3.151): none unless written.",
                ),
            ],
        }
    };
}

/// What an act does, by the key it is written under.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Act<'a> {
    /// `restart`: the unit.
    Restart(&'a Spanned<String>),
    /// `disturb`: the disturbance's word.
    Disturb(&'a Spanned<String>),
    /// `upgrade`: the machine or workload.
    Upgrade(&'a Spanned<String>),
}

impl<'a> Act<'a> {
    /// The key it is written under.
    #[must_use]
    pub fn key(self) -> &'static str {
        match self {
            Self::Restart(_) => "restart",
            Self::Disturb(_) => "disturb",
            Self::Upgrade(_) => "upgrade",
        }
    }

    /// What it is written as: the unit, the word or the machine.
    #[must_use]
    pub fn written(self) -> &'a Spanned<String> {
        match self {
            Self::Restart(written) | Self::Disturb(written) | Self::Upgrade(written) => written,
        }
    }
}

impl Step {
    /// The act it writes, where it writes exactly one.
    #[must_use]
    pub fn act(&self) -> Option<Act<'_>> {
        let mut acts = self.acts().into_iter().flatten();
        let one = acts.next()?;
        acts.next().is_none().then_some(one)
    }

    /// Every act it writes.
    fn acts(&self) -> [Option<Act<'_>>; 3] {
        [
            self.restart.as_ref().map(Act::Restart),
            self.disturb.as_ref().map(Act::Disturb),
            self.upgrade.as_ref().map(Act::Upgrade),
        ]
    }

    /// The test it reads as, the `number`th step of `test`'s: named
    /// `<name>/<number>` -- its claim `tests:<name>/<number>` -- at the
    /// test's name, of the machine the test is of, every field its own.
    /// Every field of a test's is named here and none left to a default,
    /// so that one a test gains is one a step must have.
    #[must_use]
    pub fn check(&self, test: &Test, number: usize) -> Test {
        Test {
            name: Spanned::new(format!("{}/{number}", test.name.value), test.name.defined),
            command: self.command.clone(),
            file: self.file.clone(),
            directory: self.directory.clone(),
            mount: self.mount.clone(),
            unit: self.unit.clone(),
            process: self.process.clone(),
            sysctl: self.sysctl.clone(),
            kernel: self.kernel.clone(),
            user: self.user.clone(),
            group: self.group.clone(),
            package: self.package.clone(),
            link: self.link.clone(),
            listening: self.listening.clone(),
            memory: self.memory.clone(),
            disk: self.disk.clone(),
            port: self.port.clone(),
            route: self.route.clone(),
            ping: self.ping.clone(),
            resolves: self.resolves.clone(),
            http: self.http.clone(),
            tls: self.tls.clone(),
            ntp: self.ntp.clone(),
            dhcp: self.dhcp.clone(),
            reachable: self.reachable.clone(),
            encrypted: self.encrypted.clone(),
            audit: self.audit.clone(),
            latency: self.latency.clone(),
            journal: self.journal.clone(),
            postgres: crate::schema::removed::Removed::default(),
            logged_by: crate::schema::removed::Removed::default(),
            report: self.report.clone(),
            contains: self.contains.clone(),
            value: self.value.clone(),
            method: self.method.clone(),
            body: self.body.clone(),
            json: self.json.clone(),
            valid_for: self.valid_for.clone(),
            message_id: self.message_id.clone(),
            severity: self.severity.clone(),
            version: self.version.clone(),
            to: self.to.clone(),
            free: self.free.clone(),
            within: self.within.clone(),
            from: self.from.clone(),
            by: None,
            network: self.network.clone(),
            address: self.address.clone(),
            authenticated: self.authenticated.clone(),
            status: self.status.clone(),
            holds: self.holds.clone(),
            timeout: self.timeout.clone(),
            on: None,
            files: self.files.clone(),
            steps: None,
            in_the_project: test.in_the_project,
        }
    }

    /// Where each thing it writes is written, the `number`th of `test`'s.
    #[must_use]
    pub fn spans(&self, test: &Test, number: usize) -> Vec<Location> {
        let mut spans = self.written_as_a_check(test, number);
        spans.extend(
            self.acts()
                .into_iter()
                .flatten()
                .map(|act| at(act.written())),
        );
        spans
    }

    /// Where each field of a check it writes is written: the test it reads
    /// as, but its name, which is the test's.
    fn written_as_a_check(&self, test: &Test, number: usize) -> Vec<Location> {
        self.check(test, number)
            .spans()
            .into_iter()
            .skip(1)
            .collect()
    }

    /// Whether the machine settles after it before the next step is asked:
    /// after an act, a `command`, and a page asked with a method that is not
    /// safe ([`SAFE_METHODS`]) -- each changes the machine.
    #[must_use]
    pub fn settles(&self) -> bool {
        self.act().is_some()
            || self.command.is_some()
            || self.http.is_some()
                && !SAFE_METHODS.contains(
                    &self
                        .method
                        .as_ref()
                        .map_or(super::METHOD, |method| method.value.as_str()),
                )
    }
}

/// A test's steps, `steps` of `test`, on their own terms: nothing of a check
/// beside them on the test, a step at least, each one check or one act --
/// each check as a test is, each act of its own form -- no line asked not
/// to be logged after an act, and a check among them.
pub(super) fn validate(path: &str, test: &Test, steps: &Spanned<Vec<Step>>) -> Result<(), Error> {
    nothing_beside(path, test, steps)?;
    if steps.value.is_empty() {
        return Err(invalid(
            path,
            at(steps),
            "tests.steps",
            "steps with no step",
            "a step at least: a check, or an act and a check after it",
            "steps: []".to_owned(),
            "write what the test does and asks, one step an item; a test of one kind is written \
             without steps",
        ));
    }
    let mut acted: Option<Location> = None;
    let mut checks = 0;
    for (index, step) in steps.value.iter().enumerate() {
        let number = index + 1;
        let written = step.acts().into_iter().flatten().count();
        let check = step.check(test, number);
        let kinds = check.kinds().into_iter().flatten().count();
        match (step.act(), check.kind()) {
            (Some(act), None) if kinds == 0 => {
                acting(path, act, &step.written_as_a_check(test, number))?;
                acted = Some(at(act.written()));
            }
            (None, Some(kind)) if written == 0 => {
                super::checked(path, &check, kind).map_err(of_a_step)?;
                after_an_act(path, &check, acted)?;
                checks += 1;
                if step.settles() {
                    acted = step.spans(test, number).first().copied();
                }
            }
            _ => {
                return Err(invalid(
                    path,
                    step.spans(test, number)
                        .into_iter()
                        .next()
                        .unwrap_or_else(|| at(steps)),
                    "tests.steps",
                    if written + kinds == 0 {
                        "a step that says no kind and no act"
                    } else {
                        "a step that says more than one kind or act"
                    },
                    &format!(
                        "one of {}; or one act: restart, disturb or upgrade",
                        super::KINDS
                    ),
                    format!("{written} act(s) and {kinds} kind(s) in step {number}"),
                    "write one check or one act a step, and a step of its own for each other",
                ));
            }
        }
    }
    if checks == 0 {
        return Err(invalid(
            path,
            at(steps),
            "tests.steps",
            "steps that ask nothing",
            "a check among the steps: what is to hold once the acts are done",
            format!("{} act(s), no check", steps.value.len()),
            "write the check that says what the acts are to leave behind: a test that only acts \
             holds whatever the machine does",
        ));
    }
    Ok(())
}

/// Nothing of a check written beside `steps` on `test` itself: a check's
/// fields are a step's, and the test writes its name, the machine it is
/// of, and the steps.
fn nothing_beside(path: &str, test: &Test, steps: &Spanned<Vec<Step>>) -> Result<(), Error> {
    let beside = Test {
        name: Spanned::new(String::new(), atomos_text_location::Location::UNKNOWN),
        on: None,
        by: None,
        steps: None,
        ..test.clone()
    };
    let unknown = at(&beside.name);
    let Some(location) = beside
        .spans()
        .into_iter()
        .find(|location| *location != unknown)
    else {
        return Ok(());
    };
    let (field, found) = match beside.kinds().into_iter().flatten().next() {
        Some(kind) => (
            format!("tests.{}", kind.key()),
            format!("{} beside steps", kind.key()),
        ),
        None if !beside.files.is_empty() => {
            ("tests.files".to_owned(), "files beside steps".to_owned())
        }
        None => (
            "tests".to_owned(),
            "a check's field beside steps".to_owned(),
        ),
    };
    Err(invalid(
        path,
        location,
        &field,
        "a check written on a test of steps",
        "the test's name, the machine `on` names, and its steps; every check and every file a \
         step's",
        found,
        &format!(
            "move it into the steps at line {}, as a step of its own or onto the step it belongs \
             to: a test is one kind or a list of steps, never both",
            at(steps).line
        ),
    ))
}

/// An act on its own terms: nothing of a check beside it -- `written`,
/// where the step writes a check's fields -- a unit's name to restart, a
/// disturbance by its word, a machine's name to upgrade.
fn acting(path: &str, act: Act<'_>, written: &[Location]) -> Result<(), Error> {
    if let Some(location) = written.first() {
        return Err(invalid(
            path,
            *location,
            "tests.steps",
            "a check's field beside an act",
            &format!("{} alone in its step", act.key()),
            format!("a check's field beside {}", act.key()),
            "write the check as a step of its own after the act: an act does, a check asks, \
             and a step is one of them",
        ));
    }
    match act {
        Act::Restart(unit) => super::word(
            path,
            unit,
            (
                "tests.steps.restart",
                "a unit's name: readings.service, nginx.service",
            ),
            |unit| unit.contains('.') && !unit.starts_with('.'),
        ),
        Act::Disturb(word) if DISTURBANCES.contains(&word.value.as_str()) => Ok(()),
        Act::Disturb(word) => Err(invalid(
            path,
            at(word),
            "tests.steps.disturb",
            "not a disturbance atomos does",
            &format!("one of {}", DISTURBANCES.join(", ")),
            format!("{:?}", word.value),
            "write the disturbance by the word `atomos test --leave-out` names it by",
        )),
        Act::Upgrade(machine) => crate::schema::units::named(
            path,
            "tests.steps.upgrade",
            machine,
            atomos_brake::kept::NAME,
            "names the machine or workload upgraded",
        ),
    }
}

/// A check asked after an act, `acted` where one came before it: never a
/// line asked not to be logged, which no wait shows was not -- a unit's
/// line after an act is logged once journald has read it, and the check
/// is asked once.
fn after_an_act(path: &str, check: &Test, acted: Option<Location>) -> Result<(), Error> {
    let (Some(acted), Some(_), Some(holds)) = (acted, &check.journal, &check.holds) else {
        return Ok(());
    };
    if holds.value {
        return Ok(());
    }
    Err(invalid(
        path,
        at(holds),
        "tests.steps.holds",
        "a line of the journal asked not to be logged after an act",
        "holds: true, or no holds, beside journal after an act",
        format!(
            "journal beside holds: false after the act at line {}",
            acted.line
        ),
        "ask for the line the unit logs instead, or ask that none was logged in a step before the \
         act: that nothing was said after an act is no answer a step asked once can give",
    ))
}

/// A refusal of a check among a test's steps, as the check's own refusal
/// says it, at its field among the steps: `tests.steps.<field>`.
fn of_a_step(error: Error) -> Error {
    error.refielded(|field| field.replacen("tests.", "tests.steps.", 1))
}
