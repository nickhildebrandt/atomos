// SPDX-License-Identifier: Apache-2.0

//! What the configuration claims about the finished system.
//!
//! Every declaration is a claim, and every claim must be checkable (master
//! prompt section 23). Derivation is a pure function of the parsed model, so it
//! is unit-testable in milliseconds and runs inside every `cargo test` long
//! before an image exists.
//!
//! The derivation lives beside the schema on purpose: a field and the claim it
//! makes cannot then be changed independently, and the completeness check that
//! guards §7 has both in one crate to compare.
//!
//! **Negative expectations are derived as systematically as positive ones.** A
//! rule tested only from the side that should succeed is not tested.

mod asks;
mod backup;
mod base;
pub mod blocklist;
mod bus;
mod cryptography;
mod delivery;
mod desktop;
mod dns;
pub(crate) mod dyndns;
mod engines;
mod exhaustion;
mod files;
mod firewall;
pub mod fresh_run;
mod hardening;
mod hardware;
mod health;
mod ingress;
pub(crate) mod journal;
mod k3s;
pub mod kept;
mod kernel_settings;
mod kiosk;
mod layers;
mod links;
mod manuals;
mod media;
mod memory;
mod mounts;
mod neighbours;
mod networks;
mod nss;
mod operator_tests;
mod packages;
mod power;
pub mod programs;
pub mod reading;
mod reflect;
mod services;
mod socket_started;
mod sockets;
mod ssh;
mod state;
mod storage;
mod system;
mod telemetry;
pub(crate) mod time;
pub mod toolkit;
pub mod traffic;
mod trust;
mod unit_baseline;
mod unit_files;
mod updates;
mod users;
mod vault;
pub mod wire;
mod wireguard;
pub mod world;

use atomos_test_answer::Takes;
use atomos_test_world::claim::{
    Action, Addressed, Announced, Argv, Beside, Body, CertFrom, Check, Discovery, Flood, Holding,
    Level, LinkLayer, LoggedBy, MachineName, NameFrom, PageFrom, PathKind, RouteAsked, Shared,
    Speaks, TlsFrom, Translated, media_type,
};

use self::unit_files::{AddedUnit, DropIn, Section};
use crate::schema::Config;
use crate::schema::dns::RESOLVER_UNIT;

pub use desktop::{
    CONTROL_GROUP_FILE_SYSTEM, CONTROL_GROUP_HIERARCHY, DESKTOP_COMMAND_LINE,
    FAVOURED_DYNAMIC_MODIFICATIONS, FAVOURED_MOUNT_OPTION, UNMAPPED_CONSOLES,
};
pub use engines::{ENGINE_UNIT, engines};
pub use firewall::BACKEND_AFTER_RULESET;
pub use hardening::{
    AS_SHIPPED, AbsentImporter, CEILING, CLIPBOARD_HISTORY_UNIT, CONSOLE_HOLDER_RUNS,
    CONSOLE_SESSIONS, CONSOLES, CONSOLES_LOGIND, CONSOLES_LOGIND_SAYS, CREDENTIAL_IMPORTS,
    CREDENTIAL_IMPORTS_NOT_SHIPPED, CREDENTIALS_DROP_IN, Console, ConsoleSession, CredentialImport,
    DRAWING_UNIT, Debt, EMERGENCY_RUNS, ENFORCED, Excepted, GENERATORS, GRAPHICS_DEVICE_RULES,
    GREETER_SESSION_CLASS, GREETER_SESSION_RUNS, GREETER_SESSION_UNIT, GREETER_UNIT,
    HARDENING_DROP_IN, LOGIN_PROMPTS, MASKED_GENERATORS, MASKED_UNITS, MESSAGE_DROP_IN, NAMING,
    NOTHING_DENIED, PARSER_RUN_BY_LOADERS_ALONE, PERSON_UNITS, POLKIT_PACKAGE, POWER_UNIT,
    REALTIME_UNIT, RESCUE_RUNS, RESEARCHED, RESOLVER_NOT_UNPACKED, Researched,
    SERIAL_PASSWORD_AGENT, SERIAL_PASSWORD_AGENT_RUNS, SESSION_MANAGER_UNIT, SYSTEMD_READ_AT,
    SessionKind, UDF_SIGNATURES, UDISKS_BESIDE_POLKIT, UDISKS_MOUNT_OPTIONS, UDISKS_PACKAGE,
    UNDRIVEN_GRAPHICS_RULES, UNPROFILED, UNPROFILED_SERVICES, UnitHolding, VARLINK_DROP_IN,
    VARLINK_FOR_ROOT, VarlinkSocket, claimed, console_session, enforced_on, graphics_device_rules,
    holding, kernel_command_line, parser_on, pattern_matches, profile_loader_unit, researched,
    resolver_unit_file, udisks_declared, udisks_mount_options, under_its_ceiling,
    undriven_graphics_rules, unprofiled_on,
};
pub use health::{CRASH_STORE, SMARTD_WATCHES};
pub use k3s::CLUSTER_COMMAND_LINE;
pub use kernel_settings::{
    FORWARDING, KERNEL_SETTINGS_FILE, KernelSetting, PTRACE_SCOPE, PtraceScope, forwarding,
    kernel_settings,
};
pub use links::BEYOND as LINK_BEYOND;
pub use memory::{HUGE_PAGES_ASKED, HUGE_PAGES_IN_FORCE, HUGE_PAGES_SETTING, MEMORY_COMMAND_LINE};
pub use networks::{
    ASKING, Asking, DIALS_WITH_ITS_PASSWORD, DISPATCHER, DISPATCHER_BUS_NAME,
    DISPATCHER_NOT_UNPACKED, HELD, KEA_SOCKETS, KEA_SUBNETS, LEASE_NAMES, NEVER_GIVEN, PUBLISHED,
    kea_configuration, kea_interfaces, kea_subnet_file, kea_unit, lease_names_file,
};
pub use power::POWER_SOCKET;
pub use ssh::{
    PCR_BARRIER, SSH_AUTHORISED_KEYS, SSH_CLIENT_CONFIGURATION, SSH_CLIENT_POLICY,
    SSH_CLIENT_TRANSPORT, SSH_HOST_CERTIFICATE, SSH_HOST_KEY, SSH_HOST_KEY_AGENT,
    SSH_HOST_KEY_AGENT_SOCKET, SSH_HOST_KEY_DIRECTORY, SSH_HOST_KEY_HANDED, SSH_HOST_KEY_KEEP,
    SSH_HOST_KEY_MADE, SSH_HOST_KEY_OPEN, SSH_HOST_KEY_OPENED_SAID, SSH_HOST_KEY_PLACE,
    SSH_HOST_KEY_REFUSED, SSH_HOST_KEY_SEAL, SSH_HOST_KEY_SEALED, SSH_HOST_KEY_SEALED_NOW,
    SSH_HOST_KEY_SEALING_ALLOWED, SSH_HOST_KEY_TO_MAKE, SSH_KEPT_WHEN_SET_ASIDE, SSH_KNOWN_HOSTS,
    SSH_POLICY, SSH_REVOKED_HOSTS, SSH_SERVER_CONFIGURATION, SSH_SFTP, SSH_SFTP_REFUSED,
    SshDirective, authorised_keys,
};
pub use system::{SLEEP_CONFIGURATION, SLEEP_LOGIND, UPDATED_IN_THE_BUILD};
pub use unit_baseline::baseline_as_systemd_shows;

/// Where an expectation came from, so a failure can name the declaration
/// rather than only the symptom (§6).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Origin {
    /// The field path as the user wrote it, e.g. `hostname`.
    pub field: String,
    /// The line it was written on, when it was written at all. A defaulted
    /// value has no line, and saying so is better than pointing at a line the
    /// user never typed.
    pub line: Option<u64>,
    /// Its column, where the field is one a machine of a project and its
    /// project can both hold -- an address on a network -- and the line alone
    /// does not say which file it is a line of.
    pub column: Option<u64>,
    /// Whether that line is the project file's rather than the machine's own:
    /// a machine of a project takes its name, its domain, its clock and what
    /// is a network's own from there.
    pub in_project: bool,
}

impl Origin {
    /// An expectation derived from a declared value.
    #[must_use]
    pub fn declared(field: &str, line: u64) -> Self {
        Self {
            field: field.to_owned(),
            line: Some(line),
            column: None,
            in_project: false,
        }
    }

    /// An expectation derived from a default the user did not write.
    #[must_use]
    pub fn defaulted(field: &str) -> Self {
        Self {
            field: field.to_owned(),
            line: None,
            column: None,
            in_project: false,
        }
    }

    /// An expectation derived from a declaration that is written when it has
    /// a line — the first entry of a list, say — and a default when it does
    /// not.
    #[must_use]
    pub fn written(field: &str, line: Option<u64>) -> Self {
        Self {
            field: field.to_owned(),
            line,
            column: None,
            in_project: false,
        }
    }

    /// An expectation derived from a value a machine of a project takes from
    /// the project file, at its line there: its site's clock, a link, a
    /// backup target.
    #[must_use]
    pub fn in_the_project(field: &str, line: Option<u64>) -> Self {
        Self {
            field: field.to_owned(),
            line,
            column: None,
            in_project: true,
        }
    }

    /// An expectation derived from a declared value, by its place in the
    /// file: its line and its column.
    #[must_use]
    pub fn placed<T>(field: &str, value: &atomos_yaml::Spanned<T>) -> Self {
        Self::located(field, value.defined)
    }

    /// An expectation derived from what is written at `location`: its line
    /// and its column.
    #[must_use]
    pub fn located(field: &str, location: atomos_text_location::Location) -> Self {
        Self {
            field: field.to_owned(),
            line: Some(location.line()),
            column: Some(location.column()),
            in_project: false,
        }
    }

    /// Said as the field it is written as in the file its line is in: a
    /// machine of a project is assembled from two files, and a line number
    /// is a line of one of them -- by the field the project file writes,
    /// where it is the project's ([`crate::project::written_in_the_project`]);
    /// and a network's line in a machine of a project's own file by the
    /// field that file writes there, `network`, the project's network it is
    /// on (round 15), where a configuration of a single file writes the
    /// `name` of a network of its own. One way for a claim and an opening.
    pub fn attribute(&mut self, config: &Config) {
        if let Some(line) = self.line
            && let Some(written) =
                crate::project::written_in_the_project(config, &self.field, line, self.column)
        {
            self.field = written;
            self.in_project = true;
        }
        if of_a_project(config) && !self.in_project && self.field == "networks.name" {
            "networks.network".clone_into(&mut self.field);
        }
    }

    /// The file its line is in, said before it where that is not the
    /// machine's own: `atomos.project.yaml: domain:9`. By the project file's
    /// name, which is every project's, rather than by the path it was read
    /// at -- the claims are in the image, and an image does not depend on the
    /// directory it was built from.
    #[must_use]
    pub fn file(&self) -> String {
        if self.in_project {
            format!("{}: ", crate::project::FILE)
        } else {
            String::new()
        }
    }
}

/// How long a test of an image (`atomos test`) waits for the image to
/// answer every claim it asks from inside, once started: ten minutes, the
/// one wait every claim's own time is held below (an attack's, its outer
/// bound and its judgement, `exhaustion`'s), so that a claim that runs out
/// of its time says so in its own words before the test's wait ends.
pub const ANSWERED_WITHIN: std::time::Duration = std::time::Duration::from_mins(10);

/// How the id of each of the operator's own tests begins (Q-186):
/// `tests:<name>`.
pub const OPERATORS_TEST: &str = "tests:";

/// The id of the operator's own test `name`: `tests:<name>`.
#[must_use]
pub fn operators_test(name: &str) -> String {
    format!("{OPERATORS_TEST}{name}")
}

/// One checkable claim.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Expectation {
    /// Stable identifier, `<area>:<facet>`, used in reports and to skip one.
    pub id: String,
    /// How much passing it proves.
    pub level: Level,
    /// The declaration it came from.
    pub origin: Origin,
    /// What to verify.
    pub check: Check,
    /// How it is shown able to fail (Q-230).
    pub breaker: Breaker,
}

/// How a claim is shown able to fail on a running machine (Q-230,
/// [breakers](../../../../docs/planning/breakers.md)): a claim that holds
/// whatever the machine does proves nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Breaker {
    /// The daemon's own, for what the claim's kind is about: a file's content
    /// replaced, its mode or owner changed, a link pointed elsewhere, a path
    /// moved aside -- and put back as it was.
    OfItsKind,
    /// The module's, for what only it knows how to break: `breaks` makes the
    /// property untrue on a running machine and `mends` true again, each a
    /// script `sh -c` runs as root.
    Commands {
        /// What makes it untrue.
        breaks: String,
        /// What makes it true again.
        mends: String,
    },
    /// The peer of `key` taken away from the `WireGuard` device `device`
    /// by the daemon, over WireGuard's generic family, and put back as the
    /// kernel held it: what a device's joining is broken by, with no `wg` in
    /// the image.
    WireguardPeerRemoved {
        /// The device.
        device: String,
        /// The peer's public key, base64.
        key: String,
    },
    /// The module's, for a claim untrue while units are stopped: the daemon
    /// stops them and holds them stopped while the claim is asked, and
    /// starts them again ([`Stopped`]). Every breaker that stops a unit is
    /// one: a stop alone is undone by the next start of anything that pulls
    /// the unit in.
    Stopped(Stopped),
    /// The breaker [`Guarded`] holds, whose breaking takes this server's
    /// voter of its cluster's etcd -- k3s stopped, or started again
    /// (decision 0148, amended 2026-12-26): the daemon breaks it only while
    /// the other voters keep the quorum without it, as it asks a claim that
    /// does ([`Takes::Voter`]). The quorum's guard and the units held
    /// stopped are two properties, each kept.
    TakesAVoter(Guarded),
    /// The module's, as [`Self::Commands`], whose break is a refusal of
    /// `AppArmor`'s: the refusal it provokes declared, which the breaking run
    /// excuses while the claim is broken -- and only then -- and whose absence
    /// makes the breaker wrong (roadmap M4.97).
    Refusing {
        /// What makes it untrue.
        breaks: String,
        /// What makes it true again.
        mends: String,
        /// The refusal `breaks` provokes.
        provoked: atomos_test_world::refusal::Provoked,
    },
    /// None: a property nothing on a running machine changes without harm,
    /// of one of the kinds [`Why`] lists, and said of this claim in a
    /// sentence a reviewer reads.
    Unbreakable(Why, &'static str),
}

/// A module's breaker that takes this server's voter of its cluster
/// ([`Breaker::TakesAVoter`]): its scripts, or its units held stopped --
/// never another guard, which would say the voter twice.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Guarded {
    /// As [`Breaker::Commands`].
    Commands {
        /// What makes it untrue.
        breaks: String,
        /// What makes it true again.
        mends: String,
    },
    /// As [`Breaker::Stopped`].
    Stopped(Stopped),
}

/// Units a breaker stops, held stopped by the daemon while the claim is
/// asked, and started again by the mend (docs/boot/testd.md, "How each claim
/// is broken").
///
/// A stop alone does not last: systemd starts a stopped unit again for any
/// start job that pulls it in -- a unit that wants or requires it, a name on
/// the bus it is activated by, its socket, its path unit, its timer, a unit
/// that upholds it. On 2026-12-24 and 2026-12-25 the compressed swap was
/// started again 12 to 40 ms after its breaker's stop, and its claim held
/// while it was broken. So the daemon holds each unit before it stops it: a
/// drop-in of its own over the unit whose condition no start meets while the
/// drop-in is there, which systemd reads for a unit wherever its file lies
/// -- `/etc`, where atomos's own units are and a runtime mask does not reach,
/// `/usr`, `/run`, a generator's directory, a transient unit, an instance of
/// a template (measurement 0392).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stopped {
    /// The units, as systemd names them, held and stopped together and
    /// started again in one job: at least one, or the daemon reads no
    /// breaker of the claim and says so.
    pub units: Vec<String>,
    /// How they are stopped once held.
    pub stop: Stop,
    /// The module's script `sh -c` runs as root once they are held and
    /// stopped, for the rest of what breaks the claim -- or, where it
    /// stops them itself ([`Stop::ByTheScript`]), what stops them.
    pub breaks: Option<String>,
    /// The module's script `sh -c` runs as root before they are released
    /// and started, for the rest of what mends it.
    pub mends: Option<String>,
}

impl Stopped {
    /// `units` stopped, with what requires them, and started again.
    pub fn units<I, S>(units: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            units: units.into_iter().map(Into::into).collect(),
            stop: Stop::WithWhatRequiresThem,
            breaks: None,
            mends: None,
        }
    }

    /// The same, the units that require them left running.
    #[must_use]
    pub fn alone(self) -> Self {
        Self {
            stop: Stop::Alone,
            ..self
        }
    }

    /// The same, stopped by `script` once held, where systemd's stop
    /// cannot: a mount taken away lazily from under whatever holds a file
    /// in it, which a stop of its unit refuses.
    #[must_use]
    pub fn stopped_by(self, script: impl Into<String>) -> Self {
        Self {
            stop: Stop::ByTheScript,
            breaks: Some(script.into()),
            ..self
        }
    }

    /// The same, `script` run once they are stopped -- after the script
    /// that stops them, where one does, and only once it worked.
    #[must_use]
    pub fn then(self, script: impl Into<String>) -> Self {
        let script = script.into();
        Self {
            breaks: Some(match self.breaks {
                Some(before) => format!("{before} && {script}"),
                None => script,
            }),
            ..self
        }
    }

    /// The same, `script` run before they are started again.
    #[must_use]
    pub fn mended_first_by(self, script: impl Into<String>) -> Self {
        Self {
            mends: Some(script.into()),
            ..self
        }
    }
}

/// How the units of a [`Stopped`] are stopped once they are held.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stop {
    /// By systemd, with the units that require them, as `systemctl stop`
    /// stops a unit.
    WithWhatRequiresThem,
    /// By systemd, alone, the units that require them left running
    /// (`--job-mode=ignore-dependencies`), where the claim is about what
    /// those do without them.
    Alone,
    /// By the module's script ([`Stopped::breaks`]), which systemd sees end
    /// them.
    ByTheScript,
}

/// The breaker of a claim untrue while `unit` is stopped: it stopped and
/// held so, and started again ([`Stopped`]).
fn stopped(unit: impl Into<String>) -> Breaker {
    Breaker::Stopped(Stopped::units([unit.into()]))
}

/// The kinds of property a claim may be left unbroken for (M0.17): a fixed
/// list, so that a claim without a breaker is one of these or does not
/// compile, and a new kind is a variant here, which a reviewer reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Why {
    /// Set as the kernel, a daemon or a device started: only
    /// another start changes it.
    SetAtStart,
    /// A setting the kernel moves one way only: broken, it stays so until
    /// the machine starts again.
    OneWay,
    /// Said in this boot's journal, which keeps it until the machine starts
    /// again.
    Said,
    /// What the hardware says of itself, which nothing short of the hardware
    /// failing changes.
    Hardware,
    /// What other services stand on: broken, it would take them with it.
    StoodOn,
    /// Where data lies or how it is kept: broken, the data would be written
    /// again or lost.
    Data,
    /// An operator's own test, whose breaking nothing here knows to be
    /// harmless.
    Operators,
    /// A claim that something is not so, which nothing here can make so
    /// without doing it itself.
    TurnedRound,
    /// Shown able to fail by tests of its own -- on the host, on a machine
    /// started into the state it claims is not so, or by a disturbance that
    /// puts a running machine there and takes it back (the disk's full
    /// pool, Q-265) -- never by a breaker of the claim's own.
    Elsewhere,
}

/// A breaker for a kernel setting held at `value`: another value, and back
/// (Q-230). `key` as `sysctl` takes it, slashes between its parts where a
/// device's name may hold a dot.
fn reassigned(key: &str, value: &str) -> Breaker {
    let other = match value {
        "0" | "2" => "1",
        "1" => "0",
        "3" => "2",
        // A number of seconds, or another count: one of it, which the
        // kernel takes of every such setting -- none of it it refuses of
        // some (`kernel.keys.root_maxkeys` and `root_maxbytes`, whose
        // least is one).
        number if number.parse::<u32>().is_ok() => "1",
        _ => "core",
    };
    Breaker::Commands {
        breaks: assigned(key, other),
        mends: assigned(key, value),
    }
}

/// The command that sets the kernel setting `key` to `value`, as every
/// breaker and mend of a kernel setting runs it: the one form, so that how a
/// breaker sets a setting changes in one place.
fn assigned(key: &str, value: &str) -> String {
    format!("sysctl -q -w {}", quoted(&format!("{key}={value}")))
}

/// A breaker that drops what this machine sends that `matched` -- an
/// `nftables` match -- in a table of its own beside atomos's, and takes the
/// table away again (Q-230): the firewall atomos wrote is never touched.
fn dropped_on_the_way_out(matched: &str) -> Breaker {
    dropped_on_the_way_out_and(matched, None)
}

/// [`dropped_on_the_way_out`], and `then` run once the table is there.
fn dropped_on_the_way_out_and(matched: &str, then: Option<&str>) -> Breaker {
    let then = then.map_or_else(String::new, |then| format!(" && {then}"));
    Breaker::Commands {
        breaks: format!(
            "nft add table inet atomos_broken && nft add chain inet atomos_broken out '{{ type \
             filter hook output priority 0; }}' && nft add rule inet atomos_broken out {matched} \
             drop{then}"
        ),
        mends: "nft delete table inet atomos_broken".to_owned(),
    }
}

/// Where a breaker tells the resolver something for a moment: read after
/// what atomos wrote, from the directory Unbound's configuration reads last.
const BROKEN_RESOLVER: &str = "/etc/unbound/atomos.d/zz-atomos-broken.conf";

/// A breaker that tells the resolver `lines` for a moment -- a fragment of
/// Unbound's configuration, read after what atomos wrote -- and takes them
/// back: read again each time (`systemctl reload`), which forgets what it
/// remembered and what it was told of the leases' names, told it again
/// within seconds by the service that reads Kea's leases. Readable by
/// all, whatever the breaker's mask: Unbound reads its configuration again as
/// its own user, and one it cannot read is a reload refused, which leaves
/// the claim unbroken.
fn told_the_resolver(lines: &[&str]) -> Breaker {
    let words: Vec<String> = lines.iter().map(|line| quoted(line)).collect();
    Breaker::Commands {
        breaks: format!(
            "printf '%s\\n' {} > {BROKEN_RESOLVER} && chmod 0644 {BROKEN_RESOLVER} && systemctl \
             reload {RESOLVER_UNIT}",
            words.join(" ")
        ),
        mends: format!("rm {BROKEN_RESOLVER} && systemctl reload {RESOLVER_UNIT}"),
    }
}

/// A breaker that makes `address` one the machine has no way to, by a rule
/// asked before every table of routes, and takes the rule away again
/// (Q-230): no route is touched.
fn unreachable(address: &str) -> Breaker {
    let rule = format!("to {address}/32 unreachable priority 1");
    Breaker::Commands {
        breaks: format!("ip rule add {rule}"),
        mends: format!("ip rule del {rule}"),
    }
}

/// The lookups that show what a tunnel carries is routed into it: for each
/// prefix it carries, the prefix's first and last host -- so that a route
/// that carves either half out of it is asked about -- sent by the machine,
/// and forwarded from `client`, a link a client of the machine's arrives on
/// with its source, where the machine has one; each leaving by `device`.
pub(crate) fn carried_by(
    device: &str,
    prefixes: &[atomos_ip_address::Prefix],
    client: Option<(&str, std::net::IpAddr)>,
) -> Vec<RouteAsked> {
    prefixes
        .iter()
        .flat_map(|prefix| hosts(*prefix))
        .flat_map(|destination| {
            let sent = RouteAsked {
                destination,
                arriving: None,
                mark: None,
                leaves: device.to_owned(),
                via: None,
                found: None,
            };
            let forwarded = client.map(|(link, source)| RouteAsked {
                arriving: Some((link.to_owned(), source)),
                ..sent.clone()
            });
            std::iter::once(sent).chain(forwarded)
        })
        .collect()
}

/// The first and the last host of `prefix`: its one address where it is a
/// host's, its two where it is a point-to-point link's (RFC 3021).
fn hosts(prefix: atomos_ip_address::Prefix) -> Vec<std::net::IpAddr> {
    let first = atomos_ip_address::number(prefix.network().address());
    let last = atomos_ip_address::number(prefix.last());
    let family = prefix.family();
    let at = |number: u128| family.address(number);
    match last - first {
        0 => vec![at(first)],
        1 => vec![at(first), at(last)],
        _ => vec![at(first + 1), at(last - 1)],
    }
}

/// A breaker that lays an empty filesystem over `path`, which hides what is
/// mounted there from everything that looks, and takes it away again
/// (Q-230): what is underneath stays mounted, and whoever holds a file there
/// keeps it.
fn covered(path: &str) -> Breaker {
    let path = quoted(path);
    Breaker::Commands {
        breaks: format!("mount -t tmpfs atomos-broken {path}"),
        mends: format!("umount {path}"),
    }
}

/// The script that holds the ingress program back from `interface`, which
/// the test daemon's `held-back` runs (decision 0086) -- asked by the QEMU
/// test of the gateway alone, never by a claim an image carries, since it
/// takes the program off the network (D-20261224-1421, the coordinator's
/// ruling of 2026-12-25): a runtime drop-in of its own
/// name -- beside a breaker's, `atomos-broken.conf` -- has the network's
/// unit wait, in place of its attach, for as long as it is not stopped;
/// then the unit is started again without waiting for it: it stops as ever
/// -- the network's entries and statement taken away, its Kea, bound to it,
/// stopped first -- and stays in its start, attaching nothing, its Kea's
/// start waiting behind it. Written here beside the breakers' drop-ins, the
/// one place a unit's section is laid over a machine under test.
#[must_use]
pub fn holding_back(interface: &str) -> String {
    let unit = atomos_ingress_definition::units::instance(interface);
    let laid = DropIn::new(&unit, HELD_BACK_DROP_IN).laid(&[(
        Section::Service,
        "ExecStart=\nExecStart=/usr/bin/sleep infinity\nTimeoutStartSec=infinity\n",
    )]);
    format!("{laid} && {}", restarted(&unit, Restart::Queued))
}

/// The script that releases the program again over `interface`: the
/// drop-in of [`holding_back`] taken away, whether it was laid or not, and
/// the network's unit started again -- its Kea with it.
#[must_use]
pub fn releasing(interface: &str) -> String {
    let unit = atomos_ingress_definition::units::instance(interface);
    format!(
        "rm -f {} && {}",
        DropIn::new(&unit, HELD_BACK_DROP_IN).file(),
        restarted(&unit, Restart::Waited)
    )
}

/// What the test daemon's `card-returned` is asked on `config`'s machine
/// -- the network, its number, its VLAN or 0, and the card by its socket
/// and by its name --
/// by a test of the machine's own in the QEMU test of the router alone,
/// never by a claim an image carries: it has the kernel refuse a card's
/// unit's run, which takes the program off the card (D-20261224-1421,
/// decision 0086 as amended 2026-12-24). None where no network Kea serves
/// is on a bond of two cards or more.
#[must_use]
pub fn card_returning(config: &Config) -> Option<[String; 5]> {
    ingress::card_returning(config)
}

/// What [`holding_back`]'s drop-in is named.
const HELD_BACK_DROP_IN: &str = "atomos-held-back";

/// Whether [`restarted`] waits for the restart it asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Restart {
    /// It returns once the restart is done.
    Waited,
    /// It returns once the restart is queued (`--no-block`).
    Queued,
}

/// The script with which a test starts `unit` -- one that holds a
/// protection ([`crate::protection::held`]) -- again: systemd refuses a
/// restart by hand of such a unit as it refuses a stop (decision 0086 as
/// amended 2026-12-24), so the refusal is lifted for that moment alone, by a
/// drop-in of its own under `/run`, [`RESTARTING_DROP_IN`], taken away once
/// the restart is asked -- whether or not it succeeded, so that a restart
/// that fails leaves no refusal lifted behind it; the script then fails as
/// the restart did. Only a test does this, to attach the program anew under
/// a breaker or to hold it back: nothing on the machine lifts it.
fn restarted(unit: &str, restart: Restart) -> String {
    let restarting = DropIn::new(unit, RESTARTING_DROP_IN);
    let (lifted, kept) = (
        restarting.laid(&[(Section::Unit, LIFTED)]),
        restarting.taken(),
    );
    let queued = match restart {
        Restart::Waited => "",
        Restart::Queued => " --no-block",
    };
    format!(
        "{lifted} && {{ systemctl{queued} restart {}; restarted=$?; {kept} && [ \"$restarted\" \
         = 0 ]; }}",
        quoted(unit)
    )
}

/// What [`restarted`]'s drop-in is named.
const RESTARTING_DROP_IN: &str = "atomos-restarting";

/// What a drop-in that lifts a protection's refusal of a stop says.
const LIFTED: &str = "RefuseManualStop=no\n";

/// A breaker that lays a drop-in over `unit`, `lines` in `section`, where
/// systemd reads it and nothing writes, and takes it away again (Q-230): the
/// unit keeps running, and what systemd says of it changes. Laid as every
/// breaker's drop-in is ([`DropIn`]), under a name no image carries: the
/// hardening check excepts it.
fn dropped_in(unit: &str, section: Section, lines: &str) -> Breaker {
    dropped_in_sections(unit, &[(section, lines)], None)
}

/// `breaker`, said to take this server's voter where it is one of commands
/// or of units held stopped (decision 0148, amended 2026-12-26): it is
/// broken only while the other voters keep the quorum without it. Units
/// held stopped -- k3s, NetworkManager, a network's Kea -- take it as surely
/// as commands do. A claim left unbroken stays so.
fn taking_the_voter(breaker: Breaker) -> Breaker {
    match breaker {
        Breaker::Commands { breaks, mends } => {
            Breaker::TakesAVoter(Guarded::Commands { breaks, mends })
        }
        Breaker::Stopped(stopped) => Breaker::TakesAVoter(Guarded::Stopped(stopped)),
        other => other,
    }
}

/// [`dropped_in`], with lines in more than one section of the unit, and what
/// is run after the drop-in is written and after it is taken away, if
/// anything: a unit started again over it.
fn dropped_in_sections(
    unit: &str,
    sections: &[(Section, &str)],
    then: Option<(&str, &str)>,
) -> Breaker {
    let drop_in = DropIn::new(unit, BROKEN_DROP_IN);
    let (breaks, mends) = (drop_in.laid(sections), drop_in.taken());
    match then {
        None => Breaker::Commands { breaks, mends },
        Some((broken, mended)) => Breaker::Commands {
            breaks: format!("{breaks} && {broken}"),
            mends: format!("{mends} && {mended}"),
        },
    }
}

/// What a breaker's drop-in is named.
const BROKEN_DROP_IN: &str = "atomos-broken";

/// That `unit`, which dpkg is told to leave out of its package, is not in
/// the image: systemd finds no file of it anywhere it reads units. Claimed
/// by `module` as `<module>:not_shipped/<unit>`, from `origin`. Broken by
/// one added where systemd reads it before the package's place
/// ([`AddedUnit`]), with `line` in its `section`, and taken away again.
fn not_shipped(
    module: &str,
    origin: Origin,
    unit: &str,
    section: Section,
    line: &str,
) -> Expectation {
    let added = AddedUnit::new(unit);
    Expectation {
        breaker: Breaker::Commands {
            breaks: format!(
                "{} && systemctl daemon-reload",
                added.laid(&[(section, line)])
            ),
            mends: format!("rm {} && systemctl daemon-reload", added.file()),
        },
        id: format!("{module}:not_shipped/{unit}"),
        level: Level::Three,
        origin,
        check: Check::CommandOutputContains {
            // The whole answer: `LoadState=not-found` is what `show` says of
            // a unit no file of which is anywhere systemd reads units.
            argv: Argv::from(["systemctl", "show", "--property=LoadState", unit]),
            needle: "LoadState=not-found".to_owned(),
        },
    }
}

/// That the fetcher's `request` for the loader `service` (decisions 0089
/// and 0092) is taken: no request is left in the fetcher's requests'
/// directory once the machine settled -- the loader's path unit starts it
/// while the request is there, and its first step takes it away. Claimed
/// as `id`, from `origin`. Broken by a request made while the path unit
/// is stopped, which sees nothing; mended by starting it again, which
/// starts the loader at once for a request already there -- what a path
/// unit that only watched a file being written would not do, and so not
/// what a list fetched while the loader ran would get either.
///
/// The directory is the fetcher's runtime directory, which systemd makes
/// at its first start -- the boot starts it -- and keeps past each run
/// (`RuntimeDirectoryPreserve=yes`). The breaker writes the request into
/// it and makes nothing: where the fetcher never started, there is no
/// directory, and the claim cannot be broken, which says so.
fn request_taken(service: &str, request: &str, id: &str, origin: Origin) -> Expectation {
    let path = format!("{}/{request}", atomos_feeds::program::REQUESTS);
    let place = quoted(&path);
    Expectation {
        breaker: Breaker::Stopped(
            Stopped::units([format!("{service}.path")]).then(format!(": > {place}")),
        ),
        id: id.to_owned(),
        level: Level::Three,
        origin,
        check: Check::CommandSucceeds {
            argv: Argv::new(
                "test".to_owned(),
                vec!["!".to_owned(), "-e".to_owned(), path],
            ),
        },
    }
}

/// A word as `sh` reads it back: in single quotes, each single quote in it
/// closed, escaped and opened again -- an address, a path or a network's name
/// may hold one.
#[must_use]
pub fn quoted(word: &str) -> String {
    format!("'{}'", word.replace('\'', "'\\''"))
}

/// That a command, run by `sh`, answers `value` and nothing else: the whole of
/// what it prints, a line, so that a value cannot pass on a longer one
/// holding it, at either end. A line after it is compared too, since `sh`
/// drops every line break at the end of what a command says: `value` and an
/// empty line after it -- a second filesystem's label that has none -- is
/// not `value`. `command` is quoted where it needs to be already.
fn answers(command: &str, value: &str) -> Check {
    Check::CommandSucceeds {
        argv: Argv::new(
            "sh".to_owned(),
            vec![
                "-c".to_owned(),
                format!(
                    "test \"$({command}; echo .)\" = {}",
                    quoted(&format!("{value}\n."))
                ),
            ],
        ),
    }
}

/// A value as `nmcli -g` prints one: a backslash and a colon escaped, so that
/// a list of values can be told apart from one value holding a colon.
fn as_nmcli_prints(value: &str) -> String {
    value.replace('\\', "\\\\").replace(':', "\\:")
}

/// The image's list of the packages it carries, written by the build from
/// its record once the package tooling has gone (Q-402): a paragraph a
/// package, `Package:`, `Version:` and `Architecture:`, in the order of their
/// names, as dpkg's own database writes the same three fields. What asked
/// dpkg on a running machine asks this instead.
pub const PACKAGE_LIST: &str = "/usr/lib/atomos/packages";

/// A breaker that takes `package` off the image's list, and puts the list
/// back as it was (Q-230).
fn off_the_list(package: &str) -> Breaker {
    let stanza = package.replace('.', "\\.");
    Breaker::Commands {
        breaks: format!(
            "cp -p {PACKAGE_LIST} /run/atomos-broken-packages && sed -i {} {PACKAGE_LIST}",
            quoted(&format!("/^Package: {stanza}$/,/^$/d"))
        ),
        mends: format!("mv /run/atomos-broken-packages {PACKAGE_LIST}"),
    }
}

/// That the image carries a package: its paragraph in the image's list, by
/// the `Package:` line whole, so that `vim` cannot pass on `vim-common`.
fn installed(package: &str) -> Check {
    Check::FileContains {
        path: PACKAGE_LIST.to_owned(),
        needle: format!("Package: {package}\n"),
    }
}

/// Derive everything the configuration claims about the finished system.
///
/// The result is deterministic: the same configuration yields the same
/// expectations in the same order (§13).
#[must_use]
pub fn derive(config: &Config) -> Vec<Expectation> {
    let mut out = Vec::new();
    out.extend(derive_identity(config));
    out.extend(system::derive(config));
    out.extend(packages::derive(&config.packages));
    out.extend(files::derive(&config.files));
    out.extend(users::derive(&config.users));
    out.extend(networks::derive(config));
    out.extend(neighbours::derive(config));
    out.extend(trust::derive(config));
    out.extend(cryptography::derive(config));
    out.extend(dns::derive(config));
    out.extend(time::derive(config));
    let country = config
        .country
        .as_ref()
        .map(|country| system_or_site(config, ("country", "sites.country"), country));
    out.extend(hardware::derive(
        &config.hardware,
        crate::proprietary::parts(config).firmware,
        &crate::country::of(config).code,
        country.as_ref(),
    ));
    out.extend(media::derive(config));
    out.extend(firewall::derive(config));
    out.extend(ingress::derive(config));
    out.extend(kept::derive(config));
    out.extend(reflect::derive(config));
    out.extend(operator_tests::derive(config));
    out.extend(asks::derive(config));
    out.extend(links::derive(config));
    out.extend(services::derive(config));
    out.extend(kiosk::derive(config));
    out.extend(desktop::derive(config));
    out.extend(ssh::derive(config));
    out.extend(wireguard::derive(config));
    out.extend(vault::derive(config));
    out.extend(dyndns::derive(config));
    out.extend(telemetry::derive(config));
    out.extend(k3s::derive(config));
    out.extend(storage::derive(config));
    out.extend(state::derive(config));
    out.extend(backup::derive(config));
    out.push(machine_id(config));
    out.extend(sockets::derive(config));
    out.extend(mounts::derive(config));
    out.extend(journal::derive(config));
    out.extend(delivery::derive(config));
    out.extend(updates::derive(config));
    out.extend(hardening::derive(config));
    out.extend(manuals::derive());
    out.extend(health::derive());
    out.extend(power::derive());
    out.extend(bus::derive());
    out.extend(memory::derive(config));
    out.extend(nss::derive());
    out.extend(base::derive(config));
    // Last: each sets upon the machine, and leaves it as it found it.
    out.extend(layers::derive(k3s::taken_by_an_attack(config)));
    out.extend(exhaustion::derive(config));
    for claim in &mut out {
        claim.origin.attribute(config);
    }
    out
}

/// Whether `config` is a machine of a project, assembled from its own file
/// and the project file: a configuration of a single file takes nothing
/// from anywhere, and a machine of a project takes its name from its entry
/// at least.
fn of_a_project(config: &Config) -> bool {
    !config.from_the_project.is_empty()
}

/// Where a machine's clock or country is written, `value`: its own `system`
/// block -- `own` -- or, for a machine of a project, which takes both from
/// its site (round 15), the site's line in the project file, `site`.
fn system_or_site<T>(
    config: &Config,
    (own, site): (&str, &str),
    value: &atomos_yaml::Spanned<T>,
) -> Origin {
    let line = value.defined.line();
    if of_a_project(config) {
        Origin::in_the_project(site, Some(line))
    } else {
        Origin::declared(own, line)
    }
}

/// That the machine runs with the ID `atomos-init` kept on the ESP it booted
/// from (Q-149).
fn machine_id(config: &Config) -> Expectation {
    Expectation {
        breaker: Breaker::OfItsKind,
        id: "boot:machine_id_kept".to_owned(),
        // What the machine's own init did, read back from the running machine.
        level: Level::Three,
        origin: Origin::declared("target", config.target.defined.line()),
        check: Check::MachineIdKept,
    }
}

/// What breaks the system's statement on a running machine: an
/// `os-release` naming Debian bound over its own -- where every reader looks
/// first -- and `systemd-hostnamed`, which keeps what it read, stopped, so
/// that the next question starts it again on the file bound.
const UNNAMED: &str = "printf 'NAME=\"Debian GNU/Linux\"\\nID=debian\\nVERSION_ID=\"13\"\\n\
                       PRETTY_NAME=\"Debian GNU/Linux 13 (trixie)\"\\n' \
                       > /run/atomos-broken-os-release \
                       && mount --bind /run/atomos-broken-os-release /etc/os-release \
                       && systemctl stop systemd-hostnamed.service";

/// What mends [`UNNAMED`].
const NAMED_AGAIN: &str = "umount /etc/os-release && rm -f /run/atomos-broken-os-release \
                           && systemctl stop systemd-hostnamed.service";

/// What an SSH login is greeted with (`motd(5)`), which the identity module
/// writes and a copy may replace.
const GREETING: &str = "/etc/motd";

/// What breaks the greeting on a running machine: the text it replaced --
/// Debian's, which every login opened with before roadmap M18.55 -- bound
/// over it.
const UNGREETED: &str = "printf 'The programs included with the Debian GNU/Linux system are \
                         free software;\\n' > /run/atomos-broken-motd \
                         && mount --bind /run/atomos-broken-motd /etc/motd";

/// What mends [`UNGREETED`].
const GREETED_AGAIN: &str = "umount /etc/motd && rm -f /run/atomos-broken-motd";

/// Whether the project greets a login with a text of its own: a copy that
/// replaces atomos's greeting, `/etc/motd`, saying so (roadmap M18.55,
/// Q-099). The claims of the greeting are then not made, and the build
/// adds no line to the copy (`atomos_engine::deliver::greeted`).
#[must_use]
pub fn greets_with_its_own(config: &Config) -> bool {
    config
        .files
        .iter()
        .any(|file| file.to.value == GREETING && file.replaces_atomos())
}

/// The command that holds the greeting's last line to the image's
/// `os-release` (roadmap M18.55): `greeting`'s lines are the machine's,
/// and below them the system's line names the version `IMAGE_VERSION`
/// says ([`crate::os_release::system_line`]) -- the shell's variable, as
/// `os-release` sets it, written where the version stands. It says what
/// it found where they differ.
fn greeting_versioned(greeting: &str) -> String {
    let line = crate::os_release::system_line(greeting, "$IMAGE_VERSION");
    let line = line.trim_end_matches('\n');
    format!(
        "{{ . /usr/lib/os-release && [ -n \"$IMAGE_VERSION\" ]; }} || \
         {{ echo '/usr/lib/os-release names no IMAGE_VERSION'; exit 1; }}; \
         grep -Fqx -- \"{line}\" {GREETING} || \
         {{ echo \"{GREETING} holds no line '{line}':\"; cat {GREETING}; exit 1; }}"
    )
}

/// What breaks the greeting's version on a running machine: the release
/// of atomos put back where the image's version stands -- what the line
/// said before the build wrote it -- in a copy bound over the greeting.
fn unversioned_greeting() -> String {
    format!(
        "sed 's/^\\( *{label}: {name} \\).*/\\1{version}/' {GREETING} > /run/atomos-broken-motd \
         && mount --bind /run/atomos-broken-motd {GREETING}",
        label = crate::os_release::SYSTEM,
        name = crate::os_release::NAME,
        version = crate::os_release::VERSION,
    )
}

/// The system's statement as a shell reads it, `os-release(5)`'s own way
/// for one: sourced in a shell of its own, which fails on a line it cannot
/// read, and its three fields said.
const STATED: &str = ". /etc/os-release && printf 'NAME=%s ID=%s VERSION_ID=%s\\n' \
                      \"$NAME\" \"$ID\" \"$VERSION_ID\"";

/// The claims of the greeting of a login (roadmap M18.55), of `origin`:
/// what a login shows, and the version its last line names.
fn greeted(config: &Config, origin: &Origin) -> Vec<Expectation> {
    let mut out = Vec::new();
    // What an SSH login is greeted with, asked as a person logs in -- on a
    // terminal, as the first account with a key the build made it, from the
    // first network SSH answers on -- where no copy replaces the greeting
    // (roadmap M18.55). A machine nobody logs in to that way is greeted by
    // nobody the test could stand for.
    let greeting = crate::os_release::greeting(
        &config.name.value.to_string(),
        config
            .description
            .as_ref()
            .map(|description| description.value.as_str()),
    );
    let replaced = greets_with_its_own(config);
    if let (false, Some((network, account))) = (replaced, ssh::first_login(config)) {
        out.push(Expectation {
            breaker: Breaker::Commands {
                breaks: UNGREETED.to_owned(),
                mends: GREETED_AGAIN.to_owned(),
            },
            id: "identity:greeting".to_owned(),
            level: Level::Three,
            origin: origin.clone(),
            check: Check::Greets {
                network,
                account,
                greeting: greeting.clone(),
            },
        });
    }
    // And the greeting's last line says the system as the image's own
    // `os-release` does, the version the build stamped there: the file
    // read against the file, on the machine, whoever logs in to it.
    if !replaced {
        out.push(Expectation {
            breaker: Breaker::Commands {
                breaks: unversioned_greeting(),
                mends: GREETED_AGAIN.to_owned(),
            },
            id: "identity:greeting_version".to_owned(),
            level: Level::Two,
            origin: origin.clone(),
            check: Check::CommandSucceeds {
                argv: Argv::from(["sh", "-c", &greeting_versioned(&greeting)]),
            },
        });
    }
    out
}

/// `name` and `description` reach the machine, and the system names itself
/// atomos with the release of atomos that built it (M24.56): in
/// `os-release`, which every tool reads, in `hostnamectl`, and in what an
/// SSH login is greeted with (M18.55) -- and `/etc/os-release` is the
/// image's link to it, so that what every tool reads is what the signed
/// image says, the version among it, which the build stamps there and
/// nothing writes at start (decision 0078).
fn derive_identity(config: &Config) -> Vec<Expectation> {
    let pretty = crate::os_release::pretty_name(crate::os_release::VERSION);
    let name = Origin::declared("name", config.name.defined.line());
    let unnamed = || Breaker::Commands {
        breaks: UNNAMED.to_owned(),
        mends: NAMED_AGAIN.to_owned(),
    };
    let mut out = vec![
        Expectation {
            breaker: Breaker::OfItsKind,
            id: "identity:image_id".to_owned(),
            // The file the module wrote, read back: the image's own name,
            // which only this file says.
            level: Level::One,
            origin: name.clone(),
            check: Check::FileContains {
                path: "/usr/lib/os-release".to_owned(),
                needle: format!("IMAGE_ID={}", config.name.value),
            },
        },
        // What the running machine says it is, read as a shell reads it:
        // the image's own file, through its link.
        Expectation {
            breaker: unnamed(),
            id: "identity:named".to_owned(),
            level: Level::Two,
            origin: name.clone(),
            check: Check::CommandOutputContains {
                argv: Argv::from(["sh", "-c", STATED]),
                needle: format!(
                    "NAME={0} ID={0} VERSION_ID={1}",
                    crate::os_release::NAME,
                    crate::os_release::VERSION
                ),
            },
        },
        // What systemd says the operating system is, asked over the bus as
        // every tool that shows it asks: `PRETTY_NAME`, as hostnamed read it.
        Expectation {
            breaker: unnamed(),
            id: "identity:hostnamectl".to_owned(),
            level: Level::Three,
            origin: name.clone(),
            check: Check::CommandOutputContains {
                argv: Argv::new("hostnamectl".to_owned(), Vec::new()),
                needle: format!("Operating System: {pretty}"),
            },
        },
    ];

    out.extend(greeted(config, &name));

    if let Some(description) = &config.description {
        out.push(Expectation {
            breaker: Breaker::OfItsKind,
            id: "identity:pretty_hostname".to_owned(),
            level: Level::One,
            origin: Origin::declared("description", description.defined.line()),
            check: Check::FileContains {
                path: "/etc/machine-info".to_owned(),
                needle: format!(
                    "PRETTY_HOSTNAME={}",
                    crate::schema::os_release_quoted(&description.value)
                ),
            },
        });
    }
    out.push(Expectation {
        breaker: Breaker::OfItsKind,
        id: "identity:os_release".to_owned(),
        // The link, read back from the running machine.
        level: Level::One,
        origin: Origin::declared("name", config.name.defined.line()),
        check: Check::SymlinkTargetEndsWith {
            path: "/etc/os-release".to_owned(),
            suffix: "usr/lib/os-release".to_owned(),
        },
    });
    out
}
