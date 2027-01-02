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

use super::said::{
    ADDRESS, AUDIT, AUTHENTICATED, BODY, COMMAND, CONTAINS, DHCP, DIRECTORY, DISK, ENCRYPTED, FILE,
    FILES, FREE, FROM, GROUP, HOLDS, HTTP, JOURNAL, JSON, KERNEL, LATENCY, LINK, LISTENING, MEMORY,
    MESSAGE_ID, METHOD, MOUNT, NETWORK, NTP, PACKAGE, PING, PORT, PROCESS, REACHABLE, RESOLVES,
    ROUTE, SEVERITY, STATUS, SYSCTL, Said, TIMEOUT, TLS, TO, UNIT, USER, VALID_FOR, VALUE, VERSION,
    WITHIN, either,
};
use super::{Test, TestFile, invalid};
use crate::error::{Error, Location};
use crate::schema::at;
use crate::schema::registry::{self, Absence, Block, Described, Field};
use crate::schema::units::{Duration, Program, Size};

/// The disturbances a step does once, by the words `atomos test
/// --leave-out` names them by (the manual's "How a machine is tested", "Disturbing the
/// machine"): each the act
/// the run does to every machine, and the rounds after it.
pub const DISTURBANCES: [&str; 15] = [
    "time", "delay", "loss", "cables", "provider", "air", "uplink", "dhcp", "routes", "dns",
    "disk", "member", "alone", "reset", "reboot",
];

/// The methods a request asks with that change nothing on the server (RFC
/// 9110, section 9.2.1): a page asked with one of them is a check, and with
/// any other an act.
pub const SAFE_METHODS: [&str; 4] = ["GET", "HEAD", "OPTIONS", "TRACE"];

/// The act `restart`.
const RESTART: Said = Said {
    key: "restart",
    kind: registry::Kind::Fact,
    absence: Absence::Nothing("none: no unit is restarted"),
    help: "Among a test's steps, a unit stopped and started again, as `systemctl restart` does it.",
    names: Some("a unit's name"),
};

/// The act `disturb`.
const DISTURB: Said = Said {
    key: "disturb",
    kind: registry::Kind::Fact,
    absence: Absence::Nothing("none: no disturbance is done"),
    help: "Among a test's steps, a disturbance done to the machine once, by the word `atomos test \
           --leave-out` takes.",
    names: Some("a disturbance's word"),
};

/// The act `upgrade`.
const UPGRADE: Said = Said {
    key: "upgrade",
    kind: registry::Kind::Fact,
    absence: Absence::Nothing("none: nothing is upgraded"),
    help: "Among a test's steps, the machine or a workload, by its name, upgraded to this build.",
    names: Some("a machine's or a workload's name"),
};

/// Every act, in the order the reader offers them.
const ACTS: [Said; 3] = [RESTART, DISTURB, UPGRADE];

/// One step of a test's: a check, written as a test is but for the test's
/// own name, machine and steps, or an act. Each field is a test's of the
/// same name ([`Test`]), but the acts.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Step {
    /// Described in [`Self::BLOCK`] as `restart`.
    #[serde(default)]
    pub restart: Option<Spanned<String>>,
    /// Described in [`Self::BLOCK`] as `disturb`.
    ///
    /// Its words: [`DISTURBANCES`].
    #[serde(default)]
    pub disturb: Option<Spanned<String>>,
    /// Described in [`Self::BLOCK`] as `upgrade`.
    ///
    /// atomos Migrations' rehearsal (decision 0277 §8, roadmap M3.158), which
    /// is not built yet: its claim is reported unbuilt.
    #[serde(default)]
    pub upgrade: Option<Spanned<String>>,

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
    #[serde(default)]
    pub group: Option<Spanned<String>>,
    /// Described in [`Self::BLOCK`] as `package`.
    #[serde(default)]
    pub package: Option<Spanned<String>>,
    /// Described in [`Self::BLOCK`] as `link`.
    #[serde(default)]
    pub link: Option<Spanned<String>>,
    /// Described in [`Self::BLOCK`] as `listening`.
    #[serde(default)]
    pub listening: Option<Spanned<String>>,
    /// Described in [`Self::BLOCK`] as `memory`.
    #[serde(default)]
    pub memory: Option<Spanned<Size>>,
    /// Described in [`Self::BLOCK`] as `disk`.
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
    #[serde(default)]
    pub http: Option<Spanned<crate::schema::address::Url>>,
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
    #[serde(default)]
    pub latency: Option<Spanned<String>>,
    /// Described in [`Self::BLOCK`] as `journal`.
    #[serde(default)]
    pub journal: Option<Spanned<String>>,
    /// Described in [`Self::BLOCK`] as `logged_by`.
    ///
    /// Decision 0277 §2-§3.
    #[serde(default)]
    pub logged_by: crate::schema::removed::Removed<crate::schema::removed::LoggedBy>,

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
    #[serde(default)]
    pub body: Option<Spanned<String>>,
    /// Described in [`Self::BLOCK`] as `json`.
    #[serde(default)]
    pub json: Option<Spanned<String>>,
    /// Described in [`Self::BLOCK`] as `valid_for`.
    #[serde(default)]
    pub valid_for: Option<Spanned<Duration>>,
    /// Described in [`Self::BLOCK`] as `message_id`.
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
    /// Described in [`Self::BLOCK`] as `network`.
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
    /// Described in [`Self::BLOCK`] as `files`.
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
                None, None, None, None, None, None, None, None, None, None,
            ),
        };
        &Block {
            name: "Step",
            help: "One step of a test's: a check, written as a test is but for the test's \
                own name, machine and steps, or an act -- `restart`, `disturb` or `upgrade`.",
            closed: true,
            fields: &[
                RESTART.row(Field::of(
                    restart,
                    RESTART.key,
                    RESTART.kind,
                    RESTART.absence,
                    RESTART.help,
                )),
                DISTURB.row(Field::of(
                    disturb,
                    DISTURB.key,
                    DISTURB.kind,
                    DISTURB.absence,
                    DISTURB.help,
                )),
                UPGRADE.row(Field::of(
                    upgrade,
                    UPGRADE.key,
                    UPGRADE.kind,
                    UPGRADE.absence,
                    UPGRADE.help,
                )),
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
                FILES.row(Field::of(
                    files,
                    FILES.key,
                    FILES.kind,
                    FILES.absence,
                    FILES.help,
                )),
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
            Self::Restart(_) => RESTART.key,
            Self::Disturb(_) => DISTURB.key,
            Self::Upgrade(_) => UPGRADE.key,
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
                        .map_or(super::ASKED_METHOD, |method| method.value.as_str()),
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
                        "one of {}; or one act: {}",
                        super::kinds_listed(),
                        either(&ACTS)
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
