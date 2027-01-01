// SPDX-License-Identifier: Apache-2.0

//! The operator's own tests (Q-186): each a claim, `tests:<name>`, which the
//! image carries beside the ones its configuration implies and its daemon
//! asks once, never again until it holds -- a test that holds only on its
//! third try is a test that failed twice.
//!
//! Each kind is a check the daemon or the prober asks already; `not` turns
//! it round. A command runs as the test writes it, with no shell between:
//! where it is turned round or limited in time, `sh` and `timeout` run it,
//! its words handed to them as arguments and never read as a line. A kind
//! asked from outside is the prober's, from the network its `from` names --
//! asked, like every other test, once: on the prober's line, after the
//! machine's own daemon has answered, which is when the machine has come up
//! (docs/boot/testd.md).
//!
//! A test of steps (decision 0277 §3) is a claim of kind `steps`, which the
//! run answers, and a claim each step, `tests:<name>/<number>`: a check as
//! the test it reads as would be claimed, an act as a claim of its own kind
//! that the run does. None of them is asked in a round: the run asks and
//! does them in the test's own world, one after the other.

use atomos_test_world::steps::Role;
use atomos_yaml::Spanned;

use super::{
    Action, Argv, Breaker, CertFrom, Check, Expectation, Level, LoggedBy, NameFrom, Origin,
    Outcome, PathKind, Scripted, Why,
};
use crate::error::Location;
use crate::schema::firewall::parse_port;
use crate::schema::networks::Role as NetworkRole;
use crate::schema::operator_tests::steps::Act;
use crate::schema::operator_tests::{Kind, Test};
use crate::schema::units::Program;
use crate::schema::{Config, at};

/// A page, asked from a network as a browser asks it: what [`Check::Page`]
/// asks of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PageFrom {
    /// The network it is asked from.
    pub network: String,
    /// The network whose address of this machine its host is asked at.
    pub on: String,
    /// The page, by its URL.
    pub url: String,
    /// The method it is asked with (RFC 9110, section 9): `GET` where the
    /// test names none.
    pub method: String,
    /// The content its request carries, where it carries any.
    pub body: Option<Body>,
    /// The status it is to be answered with.
    pub status: u16,
    /// What its answer is to hold beside the status.
    pub holds: Holding,
    /// How long it is given, in seconds.
    pub seconds: u32,
    /// Whether it is to be answered so -- else answered, but with another
    /// status or without what it is to hold; or, asked of a node, answered
    /// with the status and a JSON document in which no node is so.
    pub answered: bool,
}

/// The content a page's request carries (a test's `body`): the file it is
/// read from, as the configuration writes it, and the media type the
/// request says it is. The bytes are no part of the claim, which an image
/// carries wherever it goes: `atomos test`, which has the configuration's
/// directory, reads them when it tests the machine, and hands them to the
/// prober alone (Q-146).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Body {
    /// The file, as the configuration writes it.
    pub from: String,
    /// The media type its request says, from the file's name ([`media_type`]).
    pub media_type: &'static str,
}

/// The media type a request's content is said to be in, from the name of
/// the file it is read from: the registered type of the few formats an
/// application is sent -- JSON (RFC 8259), XML (RFC 7303), YAML (RFC 9512),
/// HTML, CSV (RFC 4180), text -- and `application/octet-stream` for any
/// other, the type of bytes nothing is said of (RFC 2046, section 4.5.1).
#[must_use]
pub fn media_type(from: &str) -> &'static str {
    let name = from.rsplit('/').next().unwrap_or(from);
    let extension = name
        .rsplit_once('.')
        .map(|(_, extension)| extension.to_ascii_lowercase());
    match extension.as_deref() {
        Some("json") => "application/json",
        Some("xml") => "application/xml",
        Some("yaml" | "yml") => "application/yaml",
        Some("html" | "htm") => "text/html; charset=utf-8",
        Some("csv") => "text/csv; charset=utf-8",
        Some("txt") => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}

/// What a page's answer is to hold beside its status.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Holding {
    /// Nothing more: the status alone.
    Status,
    /// A text, somewhere in its content.
    Text(String),
    /// A node a JSONPath query (RFC 9535) selects in its content, read as
    /// JSON -- with `value`, a node that is that value: a string by its
    /// text, a number by its value, `true`, `false` or `null` by that word.
    Node {
        /// The query.
        path: String,
        /// The value a selected node is to be.
        value: Option<String>,
    },
}

/// Why a command's test has no breaker: the operator's, which says what is
/// asked of the machine and not how to make it untrue.
const AN_OPERATORS_COMMAND: &str = "an operator's test of a command: it says what is asked, and \
                                    nothing says how to make that untrue";

/// Why a test of a unit's journal has no breaker.
const A_LINE_SAID: &str = "a unit's lines in this boot's journal: a line written cannot be \
                           unwritten, and no test logs as another unit";

/// Why a test of steps has no breaker of its own: it is broken by breaking
/// its last check, in its own world (decision 0277 §3).
const BROKEN_BY_ITS_LAST_CHECK: &str = "a test's steps, shown able to fail by breaking their last \
                                        check in the test's own world, as that check's kind \
                                        breaks it";

/// Why an act has no breaker.
const AN_ACT: &str = "an act among a test's steps, which does rather than asks";

/// Why upgrading is not built yet.
const UPGRADING: &str = "upgrading a machine or a workload is atomos Migrations' rehearsal (decision \
                         0277 §8), built by roadmap M3.158 on M16.3";

/// Every test of the block, a claim each -- and a test of steps a claim
/// each step besides (decision 0277 §6: a step's result is a sub-result,
/// `tests:<name>/<number>`).
pub(super) fn derive(config: &Config) -> Vec<Expectation> {
    config
        .tests
        .iter()
        .flat_map(|test| claims(config, test))
        .collect()
}

/// The claims of one test: its one kind's, or its steps' and theirs.
fn claims(config: &Config, test: &Test) -> Vec<Expectation> {
    let Some(steps) = &test.steps else {
        return claimed(config, test).into_iter().collect();
    };
    let mut claims = vec![Expectation {
        breaker: Breaker::Unbreakable(Why::Elsewhere, BROKEN_BY_ITS_LAST_CHECK),
        id: super::operators_test(&test.name.value),
        level: Level::Three,
        origin: Origin::placed("tests.steps", steps),
        check: Check::Steps(
            steps
                .value
                .iter()
                .map(|step| match (step.act(), step.settles()) {
                    (Some(_), _) => Role::Act,
                    (None, true) => Role::CheckedAct,
                    (None, false) => Role::Check,
                })
                .collect(),
        ),
    }];
    for (index, step) in steps.value.iter().enumerate() {
        let check = step.check(test, index + 1);
        claims.extend(match step.act() {
            Some(act) => Some(acted(&check, act)),
            None => claimed(config, &check).map(|claim| Expectation {
                origin: Origin {
                    field: claim.origin.field.replacen("tests.", "tests.steps.", 1),
                    ..claim.origin
                },
                ..claim
            }),
        });
    }
    claims
}

/// The claim of an act, the step `check` reads as: done by `atomos test`,
/// and never broken. Upgrading is not built.
fn acted(check: &Test, act: Act<'_>) -> Expectation {
    let written = act.written();
    let (field, action) = match act {
        Act::Restart(unit) => ("tests.steps.restart", Action::Restart(unit.value.clone())),
        Act::Disturb(word) => ("tests.steps.disturb", Action::Disturb(word.value.clone())),
        Act::Upgrade(machine) => (
            "tests.steps.upgrade",
            Action::Upgrade(machine.value.clone()),
        ),
    };
    let check_of_it = match action {
        Action::Upgrade(_) => Check::Unbuilt {
            why: UPGRADING.to_owned(),
            claim: Box::new(Check::Act(action)),
        },
        _ => Check::Act(action),
    };
    Expectation {
        breaker: Breaker::Unbreakable(Why::Operators, AN_ACT),
        id: super::operators_test(&check.name.value),
        level: Level::Three,
        origin: Origin::placed(field, written),
        check: check_of_it,
    }
}

/// A claim as a kind makes it: the field it is written under and its place,
/// how much it proves, what is asked, and how it is broken.
type Made = (&'static str, Location, Level, Check, Breaker);

/// One test's claim, for a test with its one kind -- which the check holds
/// every test to -- of the machine `config` describes.
fn claimed(config: &Config, test: &Test) -> Option<Expectation> {
    let not = test.negated();
    let kind = test.kind()?;
    let (field, place, level, check, breaker) = if kind.from_outside().is_some() {
        from_outside(config, test, kind, not)?
    } else {
        of_itself(test, kind, not)?
    };
    Some(Expectation {
        breaker,
        id: super::operators_test(&test.name.value),
        level,
        origin: Origin::at(field, place),
        check,
    })
}

/// The claim of a kind the machine answers of itself.
#[expect(
    clippy::too_many_lines,
    reason = "one arm per kind, exhaustive: a kind added and not claimed here is a compile error"
)]
fn of_itself(test: &Test, kind: Kind<'_>, not: bool) -> Option<Made> {
    let name = test.name.value.as_str();
    Some(match kind {
        // A logged line is what such a test claims, so a failure points at
        // the unit that never logged it.
        Kind::Command(argv) => (
            "tests.command",
            at(argv),
            Level::Three,
            command(name, &argv.value, test.timeout_seconds(), not),
            Breaker::Unbreakable(Why::Operators, AN_OPERATORS_COMMAND),
        ),
        Kind::File(file, contains) => {
            let contains = contains.map(|needle| needle.value.as_str());
            (
                "tests.file",
                at(file),
                Level::One,
                a_file(&file.value, contains, not),
                file_breaker(&test.name.value, &file.value, contains, not),
            )
        }
        Kind::Directory(directory) => (
            "tests.directory",
            at(directory),
            Level::One,
            a_directory(&directory.value, not),
            if not {
                Breaker::Commands {
                    breaks: format!("mkdir {}", super::quoted(&directory.value)),
                    mends: format!("rmdir {}", super::quoted(&directory.value)),
                    outcome: Outcome::Otherwise,
                }
            } else {
                Breaker::OfItsKind
            },
        ),
        Kind::Mount(mount) => (
            "tests.mount",
            at(mount),
            Level::Three,
            turned(name, &["findmnt", "--mountpoint", &mount.value], not),
            mounted(&mount.value, not),
        ),
        // Asked as every derived claim asks a unit, so that a test that asks
        // a service's unit asks what `services:running` asks -- one check,
        // one spelling -- and is said as repeating it (Q-566).
        Kind::Unit(unit) => (
            "tests.unit",
            at(unit),
            Level::Three,
            if not {
                Check::unit_not_active(&unit.value)
            } else {
                Check::unit_active(&unit.value)
            },
            started_otherwise(&unit.value, not),
        ),
        Kind::Process(process) => (
            "tests.process",
            at(process),
            Level::Three,
            running(name, &process.value, not),
            Breaker::Unbreakable(
                Why::Operators,
                "a process of the operator's, which nothing here knows how to stop and start",
            ),
        ),
        Kind::Sysctl(key, value) => (
            "tests.sysctl",
            at(key),
            Level::Three,
            set_to(&key.value, value.map(|value| value.value.as_str()), not),
            Breaker::Unbreakable(
                Why::Operators,
                "a kernel setting of the operator's, whose other values nothing here can say \
                 are harmless",
            ),
        ),
        Kind::Kernel(module) => (
            "tests.kernel",
            at(module),
            Level::Three,
            loaded(&module.value, not),
            Breaker::Unbreakable(
                Why::Operators,
                "a module of the operator's, which may be built into the kernel and so not \
                 taken out",
            ),
        ),
        Kind::User(account) => (
            "tests.user",
            at(account),
            Level::Two,
            turned(name, &["getent", "passwd", &account.value], not),
            Breaker::Unbreakable(
                Why::Operators,
                "an account of the operator's, which a service may be running as",
            ),
        ),
        Kind::Group(group) => (
            "tests.group",
            at(group),
            Level::Two,
            turned(name, &["getent", "group", &group.value], not),
            Breaker::Unbreakable(
                Why::Operators,
                "a group of the operator's, which an account may be in",
            ),
        ),
        Kind::Package(package, version) => (
            "tests.package",
            at(package),
            Level::Two,
            scripted(
                name,
                &format!(
                    "awk -v p=\"$0\" -v v=\"$1\" '$1 == \"Package:\" {{ here = $2 == p }} \
                     here && $1 == \"Version:\" && (v == \"\" || index($2, v) == 1) {{ found = 1 \
                     }} END {{ exit !found }}' {}",
                    super::PACKAGE_LIST
                ),
                &[
                    &package.value,
                    version.map_or("", |version| version.value.as_str()),
                ],
                not,
            ),
            Breaker::Unbreakable(
                Why::Operators,
                "a package of Debian's, which taken out takes what depends on it with it",
            ),
        ),
        Kind::Link(link, target) => (
            "tests.link",
            at(link),
            Level::One,
            scripted(
                name,
                "test \"$(readlink -- \"$0\")\" = \"$1\"",
                &[&link.value, &target?.value],
                not,
            ),
            if not {
                Breaker::Unbreakable(
                    Why::TurnedRound,
                    "a link that is not to be there, which nothing here knows where to point",
                )
            } else {
                let (link, aside) = (
                    super::quoted(&link.value),
                    super::quoted(&format!("{}.atomos-broken", link.value)),
                );
                Breaker::Commands {
                    breaks: format!("mv -T -- {link} {aside}"),
                    mends: format!("mv -T -- {aside} {link}"),
                    outcome: Outcome::Otherwise,
                }
            },
        ),
        Kind::Listening(port) => (
            "tests.listening",
            at(port),
            Level::Three,
            listening(name, &port.value, not)?,
            Breaker::Unbreakable(
                Why::Operators,
                "a port of the operator's, which nothing here knows what stops listening on",
            ),
        ),
        Kind::Memory(size) => (
            "tests.memory",
            at(size),
            Level::Three,
            Check::MemoryAvailable {
                bytes: size.value.bytes(),
                at_least: !not,
            },
            Breaker::Unbreakable(
                Why::Operators,
                "the machine's memory, which nothing here takes away without taking what runs",
            ),
        ),
        Kind::Disk(path, free) => (
            "tests.disk",
            at(path),
            Level::Three,
            Check::SpaceAvailable {
                path: path.value.clone(),
                bytes: free?.value.bytes(),
                at_least: !not,
            },
            Breaker::Unbreakable(
                Why::Operators,
                "a filesystem filled is a disturbance of its own (Q-265), not a test's breaker",
            ),
        ),
        Kind::Journal(unit) => (
            "tests.journal",
            at(unit),
            Level::Three,
            Check::Logged(LoggedBy {
                unit: unit.value.clone(),
                contains: test.contains.as_ref().map(|text| text.value.clone()),
                message_id: test
                    .message_id
                    .as_ref()
                    .map(|identifier| identifier.value.clone()),
                severity: test
                    .severity
                    .as_ref()
                    .and_then(|severity| atomos_journal::Priority::of_word(&severity.value)),
                logged: !not,
            }),
            Breaker::Unbreakable(Why::Said, A_LINE_SAID),
        ),
        Kind::Port(_)
        | Kind::Route(..)
        | Kind::Ping(_)
        | Kind::Resolves(_)
        | Kind::Http(..)
        | Kind::Tls(_)
        | Kind::Ntp(_)
        | Kind::Dhcp(_)
        | Kind::Reachable(_)
        | Kind::Encrypted(_)
        | Kind::Audit(_)
        | Kind::Latency(..) => return None,
    })
}

/// The claim of a kind the prober asks from outside, from the network the
/// test's `from` names, of the machine `config` describes.
fn from_outside(config: &Config, test: &Test, kind: Kind<'_>, not: bool) -> Option<Made> {
    Some(match kind {
        Kind::Latency(port, within) => return waited(test, port, within?, not),
        Kind::Port(written) => {
            let (network, on) = (from(test)?, test.asked_at()?.value.clone());
            let port = parse_port(&written.value)?;
            (
                "tests.port",
                at(written),
                Level::Three,
                if not {
                    Check::PortNotReachableFrom { network, on, port }
                } else {
                    Check::PortReachableFrom { network, on, port }
                },
                Breaker::OfItsKind,
            )
        }
        Kind::Route(to, port) => (
            "tests.route",
            at(to),
            Level::Three,
            routed(from(test)?, to.value.clone(), port, not)?,
            Breaker::OfItsKind,
        ),
        Kind::Ping(to) => (
            "tests.ping",
            at(to),
            Level::Three,
            Check::Echoed {
                from: from(test)?,
                to: to.value.clone(),
                answered: !not,
            },
            Breaker::OfItsKind,
        ),
        Kind::Resolves(name) => {
            let asked = NameFrom {
                network: from(test)?,
                on: test.asked_at()?.value.clone(),
                name: name.value.clone(),
                address: test.address.as_ref().map(|address| address.value.clone()),
                dnssec: test.authenticated(),
                answered: !not,
                at: None,
            };
            let breaker = answered_otherwise(config, &asked);
            (
                "tests.resolves",
                at(name),
                Level::Four,
                Check::Resolves(asked),
                breaker,
            )
        }
        Kind::Http(url, contains) => (
            "tests.http",
            at(url),
            Level::Four,
            Check::Page(PageFrom {
                network: from(test)?,
                on: test.asked_at()?.value.clone(),
                url: url.value.as_written().to_owned(),
                method: test.method_or_default().to_owned(),
                body: test.body.as_ref().map(|body| Body {
                    from: body.value.clone(),
                    media_type: super::media_type(&body.value),
                }),
                status: test.status_or_default(),
                holds: held(test, contains),
                seconds: test.timeout_seconds(),
                answered: !not,
            }),
            unless_turned(
                not,
                "a page that is to be answered otherwise, which nothing here can make the \
                 machine answer so without serving it itself",
            ),
        ),
        Kind::Tls(_) | Kind::Ntp(_) | Kind::Dhcp(_) => return served(test, kind, not),
        Kind::Reachable(_) | Kind::Encrypted(_) | Kind::Audit(_) => {
            return secured(test, kind, not);
        }
        Kind::Command(_)
        | Kind::File(..)
        | Kind::Directory(_)
        | Kind::Mount(_)
        | Kind::Unit(_)
        | Kind::Process(_)
        | Kind::Sysctl(..)
        | Kind::Kernel(_)
        | Kind::User(_)
        | Kind::Group(_)
        | Kind::Package(..)
        | Kind::Link(..)
        | Kind::Listening(_)
        | Kind::Memory(_)
        | Kind::Disk(..)
        | Kind::Journal(_) => return None,
    })
}

/// The claim of a kind the prober asks of what the machine serves a client
/// on a network: a certificate, the time, an address.
fn served(test: &Test, kind: Kind<'_>, not: bool) -> Option<Made> {
    Some(match kind {
        Kind::Tls(site) => {
            let (name, port) = crate::schema::address::site_or_written(&site.value, 443);
            (
                "tests.tls",
                at(site),
                Level::Four,
                Check::Certified(CertFrom {
                    network: from(test)?,
                    on: test.asked_at()?.value.clone(),
                    name: name.clone(),
                    port,
                    valid_for: horizon(test),
                    answered: !not,
                }),
                unless_turned(
                    not,
                    "a certificate that is to be trusted by no root, which nothing here can \
                     make the machine serve without serving it itself",
                ),
            )
        }
        Kind::Ntp(network) => (
            "tests.ntp",
            at(network),
            Level::Three,
            Check::Clocked {
                network: from(test)?,
                on: network.value.clone(),
                answered: !not,
            },
            unless_turned(
                not,
                "a clock that is not to answer, which nothing here can make answer without \
                 serving the time itself",
            ),
        ),
        Kind::Dhcp(within) => (
            "tests.dhcp",
            at(within),
            Level::Three,
            Check::Leased {
                network: from(test)?,
                within: within.value.clone(),
                answered: !not,
            },
            unless_turned(
                not,
                "a network that is to be handed no address there, which nothing here can make \
                 the machine hand one out on without serving it itself",
            ),
        ),
        Kind::Command(_)
        | Kind::File(..)
        | Kind::Directory(_)
        | Kind::Mount(_)
        | Kind::Unit(_)
        | Kind::Process(_)
        | Kind::Sysctl(..)
        | Kind::Kernel(_)
        | Kind::User(_)
        | Kind::Group(_)
        | Kind::Package(..)
        | Kind::Link(..)
        | Kind::Listening(_)
        | Kind::Memory(_)
        | Kind::Disk(..)
        | Kind::Port(_)
        | Kind::Route(..)
        | Kind::Ping(_)
        | Kind::Resolves(_)
        | Kind::Http(..)
        | Kind::Reachable(_)
        | Kind::Encrypted(_)
        | Kind::Audit(_)
        | Kind::Latency(..)
        | Kind::Journal(_) => return None,
    })
}

/// The claim of how long a connection takes (Q-256): from the network the
/// test's `from` names, at most `within`, or -- turned round -- longer.
fn waited(
    test: &Test,
    port: &Spanned<String>,
    within: &Spanned<crate::schema::units::Duration>,
    not: bool,
) -> Option<Made> {
    Some((
        "tests.latency",
        at(port),
        Level::Three,
        Check::Latency {
            network: from(test)?,
            on: test.asked_at()?.value.clone(),
            port: parse_port(&port.value)?,
            within: within.value.milliseconds(),
            answered: !not,
        },
        unless_turned(
            not,
            "a port that is to answer slowly, which nothing here can make so without slowing \
             what answers on it",
        ),
    ))
}

/// The claim of a kind the prober asks of the machine's security: what
/// answers at all, what speaks TLS, and what an auditor finds.
fn secured(test: &Test, kind: Kind<'_>, not: bool) -> Option<Made> {
    let (network, on) = (from(test)?, test.asked_at()?.value.clone());
    Some(match kind {
        Kind::Reachable(ports) => (
            "tests.reachable",
            at(ports),
            Level::Four,
            Check::Exposed {
                network,
                on,
                ports: ports
                    .value
                    .iter()
                    .map(|port| parse_port(&port.value))
                    .collect::<Option<_>>()?,
                answered: !not,
            },
            Breaker::OfItsKind,
        ),
        Kind::Encrypted(port) => (
            "tests.encrypted",
            at(port),
            Level::Four,
            Check::Encrypted {
                network,
                on,
                port: parse_port(&port.value)?,
                answered: !not,
            },
            unless_turned(
                not,
                "a port that is to answer in the clear, which nothing here can make so without \
                 serving it itself",
            ),
        ),
        Kind::Audit(target) => (
            "tests.audit",
            at(target),
            Level::Four,
            Check::Audited {
                network,
                on,
                target: target.value.clone(),
                answered: !not,
            },
            match (not, target.value.as_str()) {
                (false, "ssh") => super::ssh::audit_broken(),
                (false, _) => Breaker::Unbreakable(
                    Why::Operators,
                    "a TLS server this configuration does not describe, which nothing here knows \
                     how to make weaker",
                ),
                (true, _) => Breaker::Unbreakable(
                    Why::Operators,
                    "an audit that is to find something, which nothing here can make the \
                     machine weaker for",
                ),
            },
        ),
        Kind::Command(_)
        | Kind::File(..)
        | Kind::Directory(_)
        | Kind::Mount(_)
        | Kind::Unit(_)
        | Kind::Process(_)
        | Kind::Sysctl(..)
        | Kind::Kernel(_)
        | Kind::User(_)
        | Kind::Group(_)
        | Kind::Package(..)
        | Kind::Link(..)
        | Kind::Listening(_)
        | Kind::Memory(_)
        | Kind::Disk(..)
        | Kind::Port(_)
        | Kind::Route(..)
        | Kind::Ping(_)
        | Kind::Resolves(_)
        | Kind::Http(..)
        | Kind::Tls(_)
        | Kind::Ntp(_)
        | Kind::Dhcp(_)
        | Kind::Latency(..)
        | Kind::Journal(_) => return None,
    })
}

/// What a page's answer is to hold beside its status: the text it holds,
/// the node a query selects -- with the value it is -- or nothing more.
fn held(test: &Test, contains: Option<&Spanned<String>>) -> Holding {
    match (contains, &test.json) {
        (Some(written), _) => Holding::Text(written.value.clone()),
        (None, Some(path)) => Holding::Node {
            path: path.value.clone(),
            value: test.value.as_ref().map(|value| value.value.clone()),
        },
        (None, None) => Holding::Status,
    }
}

/// A certificate's horizon, in seconds, where the test names one.
pub(super) fn horizon(test: &Test) -> Option<u64> {
    test.valid_for
        .as_ref()
        .map(|valid_for| valid_for.value.seconds())
}

/// How a kind asked from outside is broken: as its kind is -- closed, at
/// its port, from its network -- and, turned round, not at all, as `why`
/// says.
fn unless_turned(not: bool, why: &'static str) -> Breaker {
    if not {
        Breaker::Unbreakable(Why::TurnedRound, why)
    } else {
        Breaker::OfItsKind
    }
}

/// The network a kind asked from outside is asked from.
fn from(test: &Test) -> Option<String> {
    test.from.as_ref().map(|from| from.value.clone())
}

/// What crosses from one network to the other, on a port where the test
/// names one -- or, `not`, what does not.
fn routed(from: String, to: String, port: Option<&Spanned<String>>, not: bool) -> Option<Check> {
    let port = match port {
        Some(written) => Some(parse_port(&written.value)?),
        None => None,
    };
    Some(match (port, not) {
        (None, false) => Check::RoutesFrom { from, to },
        (Some(port), false) => Check::ForwardsPort { from, to, port },
        (port, true) => Check::DoesNotRouteFrom { from, to, port },
    })
}

/// Why a name asked on a network the machine's resolver does not serve has
/// no breaker.
const ANSWERED_BY_THE_OPERATOR: &str = "a name asked on a network the machine's resolver does \
                                        not serve, whose clients atomos's resolver answers \
                                        nothing there -- bound for a cluster's pods alone, or \
                                        not at all -- so that what answers, if anything does, is \
                                        a service of the operator's, which nothing here knows \
                                        how to make answer otherwise";

/// How a name's test is broken (Q-230), by where the machine's resolver is
/// asked: at its address on the network the test is asked from -- the one
/// address a client there reaches, as the firewall drops a question for
/// another of the machine's addresses, which is why a name asked at one
/// network from another is refused when the configuration is read -- and
/// answered from that network's view of the resolver first
/// ([`super::told_the_view`]):
///
/// | Asked at, and from | Broken |
/// |---|---|
/// | a network it serves | in that network's view |
/// | a network it does not serve | never: [`ANSWERED_BY_THE_OPERATOR`] |
///
/// In the view, whether it holds the name -- the machine's own, its
/// pair's, a neighbour's -- or not -- a lease's, the world's, none -- the
/// name is told to be nowhere; or, where it is not to resolve, or not to
/// `address`, that it is there, at that address or at one of TEST-NET-1's:
/// answered, so that a test broken fails by its answer and never by a
/// resolver gone quiet.
fn answered_otherwise(config: &Config, asked: &NameFrom) -> Breaker {
    if !serves(config, &asked.on) {
        return Breaker::Unbreakable(Why::Operators, ANSWERED_BY_THE_OPERATOR);
    }
    super::told_the_view(
        &asked.on,
        &asked.name,
        (!asked.answered).then(|| asked.address.as_deref().unwrap_or("192.0.2.53")),
    )
}

/// Whether the machine's resolver serves `network`: answers its clients,
/// from a view of the network's name -- every network the machine provides,
/// as `atomos_modules::networks` has Unbound serve each, under the
/// instance's domain, which a machine that provides one has (Q-278).
fn serves(config: &Config, network: &str) -> bool {
    config.networks.iter().any(|declared| {
        declared.name.value == network && declared.role.value == NetworkRole::Provider
    })
}

/// A file there -- holding `contains`, where it says -- or not.
fn a_file(path: &str, contains: Option<&str>, not: bool) -> Check {
    match (contains, not) {
        (Some(needle), false) => Check::FileContains {
            path: path.to_owned(),
            needle: needle.to_owned(),
        },
        (Some(needle), true) => Check::CommandOutputExcludes {
            argv: Argv::new(["cat", path]),
            needle: needle.to_owned(),
        },
        (None, false) => Check::PathIs {
            path: path.to_owned(),
            kind: PathKind::File,
        },
        (None, true) => succeeds(&["test", "!", "-e", path]),
    }
}

/// A directory there, or not.
fn a_directory(path: &str, not: bool) -> Check {
    if not {
        succeeds(&["test", "!", "-d", path])
    } else {
        Check::PathIs {
            path: path.to_owned(),
            kind: PathKind::Directory,
        }
    }
}

/// A kernel module loaded, or not.
fn loaded(module: &str, not: bool) -> Check {
    let loaded = format!("/sys/module/{module}");
    if not {
        succeeds(&["test", "!", "-d", &loaded])
    } else {
        succeeds(&["test", "-d", &loaded])
    }
}

/// A mount broken by its unit, as systemd mounts it -- the path escaped as
/// systemd names the unit; and where nothing is to be mounted there, by a
/// memory file system mounted there for a moment. The test, asked of
/// `findmnt`, meets another answer.
fn mounted(path: &str, not: bool) -> Breaker {
    if not {
        return Breaker::Commands {
            breaks: format!("mount -t tmpfs atomos-broken {}", super::quoted(path)),
            mends: format!("umount {}", super::quoted(path)),
            outcome: Outcome::Otherwise,
        };
    }
    Breaker::Stopped(super::Stopped::units(
        crate::schema::storage::mount_point::mount_unit(path),
        Outcome::Otherwise,
    ))
}

/// How a file's test is broken: as its kind is, where the daemon breaks a
/// file by its kind -- moved aside, its content replaced -- and where it is
/// to be absent, or not to hold a line, by making it there, or holding it,
/// and putting it back as it was. Broken so, the test meets another
/// answer: the file there, or holding the line.
fn file_breaker(name: &str, path: &str, contains: Option<&str>, not: bool) -> Breaker {
    let file = super::quoted(path);
    match (contains, not) {
        (_, false) => Breaker::OfItsKind,
        (None, true) => Breaker::Commands {
            breaks: format!("touch {file}"),
            mends: format!("rm {file}"),
            outcome: Outcome::Otherwise,
        },
        (Some(needle), true) => {
            let aside = format!("/run/atomos-test-{name}");
            Breaker::Commands {
                breaks: format!(
                    "cp -a {file} {aside} && printf '%s\\n' {} >> {file}",
                    super::quoted(needle)
                ),
                mends: format!("cat {aside} > {file} && rm {aside}"),
                outcome: Outcome::Otherwise,
            }
        }
    }
}

/// How a unit's test is broken: the unit stopped and held so -- or, where
/// it is not to be active, started -- and put back. The test, a command
/// that reads the unit's state as `systemctl` says it, meets another
/// answer: the other state.
fn started_otherwise(unit: &str, not: bool) -> Breaker {
    if !not {
        return super::stopped(unit, Outcome::Otherwise);
    }
    Breaker::Commands {
        breaks: format!("systemctl start {}", super::quoted(unit)),
        mends: format!("systemctl stop {}", super::quoted(unit)),
        outcome: Outcome::Otherwise,
    }
}

/// A process of the name the kernel keeps, compared whole -- or none: the
/// claim of the test `test`.
fn running(test: &str, name: &str, not: bool) -> Check {
    let found = "for d in /proc/[0-9]*; do [ \"$(cat \"$d/comm\" 2>/dev/null)\" = \"$0\" ] && \
                 exit 0; done; exit 1";
    let script = if not {
        format!("! ( {found} )")
    } else {
        found.to_owned()
    };
    Check::CommandSucceeds {
        argv: of_the_test(test, words(&["sh", "-c", &script, name])),
    }
}

/// A kernel setting holding `value`, or not: the setting as the operator
/// names it, as `sysctl.d(5)` spells a name, read by the test daemon itself.
fn set_to(key: &str, value: Option<&str>, not: bool) -> Check {
    Check::KernelSetting {
        name: key.to_owned(),
        value: value.unwrap_or_default().to_owned(),
        held: !not,
    }
}

/// A command as the test `test` writes it: limited to `seconds`, and where
/// `not`, holding where it fails -- but not where it ran out of time, which
/// is no answer at all. A person's command, whatever program it names, is
/// run as written ([`Scripted::persons_test`]); the `sh` that turns it round
/// is atomos's ([`of_the_test`]).
fn command(test: &str, program: &Program, seconds: u32, not: bool) -> Check {
    let (_, run) = Scripted::persons_test(test, program, seconds);
    if !not {
        return Check::CommandSucceeds { argv: run };
    }
    let mut turned = words(&[
        "sh",
        "-c",
        "\"$@\"; status=$?; test \"$status\" -ne 0 && test \"$status\" -ne 124",
        "sh",
    ]);
    turned.extend(run.iter().cloned());
    Check::CommandSucceeds {
        argv: of_the_test(test, turned),
    }
}

/// A script of `sh`'s, its arguments `$0` on, holding where it ends with 0
/// -- or, `not`, where it does not: the claim of the test `test`.
fn scripted(test: &str, script: &str, arguments: &[&str], not: bool) -> Check {
    let script = if not {
        format!("! ( {script} )")
    } else {
        script.to_owned()
    };
    let mut argv = words(&["sh", "-c", &script]);
    argv.extend(arguments.iter().map(|word| (*word).to_owned()));
    Check::CommandSucceeds {
        argv: of_the_test(test, argv),
    }
}

/// Something on the machine listening on `port` -- `tcp/22`, `udp/53` --
/// as the kernel lists its sockets in the machine's own network: a TCP
/// socket listening, a UDP one bound. None for what is no port. The claim
/// of the test `test`.
fn listening(test: &str, port: &str, not: bool) -> Option<Check> {
    let port = parse_port(port)?;
    let (tables, state) = match port.protocol {
        crate::schema::firewall::Protocol::Tcp => ("/proc/net/tcp /proc/net/tcp6", "0A"),
        crate::schema::firewall::Protocol::Udp => ("/proc/net/udp /proc/net/udp6", "07"),
    };
    Some(scripted(
        test,
        &format!(
            "p=$(printf '%04X' \"$0\") && awk -v p=\"$p\" '$4 == \"{state}\" && $2 ~ (\":\" p \"$\") \
             {{ found = 1 }} END {{ exit !found }}' {tables}"
        ),
        &[&port.number.to_string()],
        not,
    ))
}

/// A program and its words, holding where it ends with 0, or -- `not` --
/// where it does not: the claim of the test `test`.
fn turned(test: &str, argv: &[&str], not: bool) -> Check {
    if not {
        let mut turned = words(&["sh", "-c", "! \"$@\"", "sh"]);
        turned.extend(argv.iter().map(|word| (*word).to_owned()));
        Check::CommandSucceeds {
            argv: of_the_test(test, turned),
        }
    } else {
        succeeds(argv)
    }
}

/// A program and its words, holding where it ends with 0.
fn succeeds(argv: &[&str]) -> Check {
    Check::CommandSucceeds {
        argv: Argv::new(argv.iter().copied()),
    }
}

/// `words` as the command of the claim of the test `test`, `tests:<test>`:
/// a script of atomos's for the test's kind -- [`Scripted::OperatorsTests`]'s
/// alone, its claim's id the one [`super::operators_test`] gives it.
fn of_the_test(test: &str, words: Vec<String>) -> Argv {
    Scripted::OperatorsTests.claim(test, words).1
}

/// Words, owned.
fn words(argv: &[&str]) -> Vec<String> {
    argv.iter().map(|word| (*word).to_owned()).collect()
}
