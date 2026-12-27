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

use atomos_test_world::answer::Takes;

use self::unit_files::{AddedUnit, CopiedUnit, DropIn, Section};
use crate::error::Location;
use crate::schema::Config;
use crate::schema::firewall::Port;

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
    HARDENING_DROP_IN, KERNEL_COMMAND_LINE, LOGIN_PROMPTS, MASKED_GENERATORS, MASKED_UNITS,
    MESSAGE_DROP_IN, NAMING, NOTHING_DENIED, PARSER_RUN_BY_LOADERS_ALONE, PERSON_UNITS,
    POLKIT_PACKAGE, POWER_UNIT, REALTIME_UNIT, RESCUE_RUNS, RESEARCHED,
    RESOLVER_CONTROL_NOT_UNPACKED, RESOLVER_NOT_UNPACKED, Researched, SERIAL_PASSWORD_AGENT,
    SERIAL_PASSWORD_AGENT_RUNS, SESSION_MANAGER_UNIT, SYSTEMD_READ_AT, SessionKind, UDF_SIGNATURES,
    UDISKS_BESIDE_POLKIT, UDISKS_MOUNT_OPTIONS, UDISKS_PACKAGE, UNDRIVEN_GRAPHICS_RULES,
    UNPROFILED, UNPROFILED_SERVICES, UnitHolding, VARLINK_DROP_IN, VARLINK_FOR_ROOT, VarlinkSocket,
    claimed, console_session, enforced_on, graphics_device_rules, holding, parser_on,
    pattern_matches, profile_loader_unit, researched, resolver_unit_file, udisks_declared,
    udisks_mount_options, under_its_ceiling, undriven_graphics_rules, unprofiled_on,
};
pub use hardware::{FIRMWARE_RECORD, firmware_laid};
pub use health::{CRASH_STORE, SMARTD_WATCHES};
pub use k3s::CLUSTER_COMMAND_LINE;
pub use kernel_settings::{
    FORWARDING, KERNEL_SETTINGS_FILE, KernelSetting, forwarding, kernel_settings,
};
pub use links::BEYOND as LINK_BEYOND;
pub use memory::{HUGE_PAGES_ASKED, HUGE_PAGES_IN_FORCE, HUGE_PAGES_SETTING, MEMORY_COMMAND_LINE};
pub use networks::{
    ASKING, Asking, DIALS_WITH_ITS_PASSWORD, DISPATCHER, DISPATCHER_BUS_NAME,
    DISPATCHER_NOT_UNPACKED, HELD, KEA_SOCKETS, KEA_SUBNETS, LEASE_NAMES, NAMES_RELOADED,
    NEVER_GIVEN, PUBLISHED, RELOADED, kea_configuration, kea_interfaces, kea_subnet_file, kea_unit,
    lease_names_file,
};
pub use power::POWER_SOCKET;
pub use ssh::{
    PCR_BARRIER, SSH_AUTHORISED_KEYS, SSH_CLIENT_CONFIGURATION, SSH_CLIENT_POLICY,
    SSH_CLIENT_TRANSPORT, SSH_HOST_CERTIFICATE, SSH_HOST_KEY, SSH_HOST_KEY_AGENT,
    SSH_HOST_KEY_AGENT_SOCKET, SSH_HOST_KEY_DIRECTORY, SSH_HOST_KEY_HANDED, SSH_HOST_KEY_KEEP,
    SSH_HOST_KEY_OPEN, SSH_HOST_KEY_OPENED_SAID, SSH_HOST_KEY_REFUSED, SSH_HOST_KEY_SEAL,
    SSH_HOST_KEY_SEALED, SSH_HOST_KEY_SEALED_NOW, SSH_HOST_KEY_SEALING_ALLOWED,
    SSH_HOST_KEY_TO_MAKE, SSH_KEPT_WHEN_SET_ASIDE, SSH_KNOWN_HOSTS, SSH_POLICY, SSH_REVOKED_HOSTS,
    SSH_SERVER_CONFIGURATION, SSH_SFTP, SSH_SFTP_REFUSED, SshDirective, authorised_keys,
};
pub use system::{SLEEP_CONFIGURATION, SLEEP_LOGIND, UPDATED_IN_THE_BUILD};
pub use unit_baseline::baseline_as_systemd_shows;

/// How much a check proves (§7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    /// The mechanism works. Never proof on its own.
    One,
    /// The operating system adopted the setting.
    Two,
    /// The setting is effective: the service behaves that way.
    Three,
    /// The whole stack does what it should, in the running VM.
    Four,
}

/// Where an expectation came from, so a failure can name the declaration
/// rather than only the symptom (§6): the field, and where it was written,
/// by line and column -- every place a configuration's error names has
/// both, and so has every origin written, by the constructors, which take a
/// place whole or none.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Origin {
    /// The field path as the user wrote it, e.g. `hostname`.
    field: String,
    /// Where it was written, when it was written at all. A defaulted value
    /// has no place, and saying so is better than pointing at a line the
    /// user never typed.
    at: Option<Location>,
    /// Whether that place is the project file's rather than the machine's
    /// own: a machine of a project takes its name, its domain, its clock and
    /// what is a network's own from there.
    in_project: bool,
    /// The other declarations of the same file that decide the claim with
    /// it, each by its field and place: one claim where two lines decide one
    /// fact, rather than one claim per line that fails twice for one cause
    /// (Q-617). None beside a default, which is no file's.
    also: Vec<(String, Location)>,
}

impl Origin {
    /// An expectation derived from a declared value, by its place in the
    /// file: its line and its column.
    #[must_use]
    pub fn placed<T>(field: &str, value: &atomos_yaml::Spanned<T>) -> Self {
        Self::at(field, crate::schema::at(value))
    }

    /// An expectation derived from a declaration written at `at`: what a
    /// value carries its place as once it is read -- an entry's, a
    /// reference's.
    #[must_use]
    pub fn at(field: &str, at: Location) -> Self {
        Self::written(field, Some(at))
    }

    /// An expectation derived from a default the user did not write.
    #[must_use]
    pub fn defaulted(field: &str) -> Self {
        Self::written(field, None)
    }

    /// An expectation derived from a declaration that is written when it has
    /// a place -- the first entry of a list, say -- and a default when it
    /// does not. A value atomos made rather than read has the place nought
    /// (`atomos_text_location::Location::UNKNOWN`), which no line of a file holds: a
    /// default too. Every constructor comes here, so no origin says line or
    /// column nought.
    ///
    /// `field` is a path of the schema's, written in atomos: never empty,
    /// and without a colon, a comma or a space, which would make its saying
    /// one [`FromStr`](std::str::FromStr) does not read back -- held over
    /// every claim of the reference project and the examples
    /// (tests/expectations/origins.rs).
    #[must_use]
    pub fn written(field: &str, at: Option<Location>) -> Self {
        Self {
            field: field.to_owned(),
            at: at.filter(|at| at.line > 0 && at.column > 0),
            in_project: false,
            also: Vec::new(),
        }
    }

    /// This origin, and `field` written at `value` in the same file deciding
    /// the claim with it -- where both were written: beside a default, or a
    /// value atomos made, at no place, there is no second line to name.
    #[must_use]
    pub fn and<T>(mut self, field: &str, value: &atomos_yaml::Spanned<T>) -> Self {
        let at = crate::schema::at(value);
        if self.at.is_some() && at.line > 0 && at.column > 0 {
            self.also.push((field.to_owned(), at));
        }
        self
    }

    /// The other declarations that decide the claim with it, each by its
    /// field and place.
    #[must_use]
    pub fn also(&self) -> &[(String, Location)] {
        &self.also
    }

    /// An expectation derived from a value a machine of a project takes from
    /// the project file, at its place there: its site's clock, a link, a
    /// backup target. Without a place, a default, which is no file's.
    #[must_use]
    pub fn in_the_project(field: &str, at: Option<Location>) -> Self {
        let written = Self::written(field, at);
        Self {
            in_project: written.at.is_some(),
            ..written
        }
    }

    /// The field path as the user wrote it, e.g. `hostname`.
    #[must_use]
    pub fn field(&self) -> &str {
        &self.field
    }

    /// Whether its place is the project file's rather than the machine's
    /// own.
    #[must_use]
    pub const fn in_project(&self) -> bool {
        self.in_project
    }

    /// The line it was written on, when it was written at all.
    #[must_use]
    pub fn line(&self) -> Option<u64> {
        self.at.map(|at| at.line)
    }

    /// Its line and column, when it was written at all.
    #[must_use]
    pub const fn place(&self) -> Option<Location> {
        self.at
    }

    /// Said as the field it is written as in the file its line is in: a
    /// machine of a project is assembled from two files, and a line number
    /// is a line of one of them -- by the field the project file writes,
    /// where it is the project's ([`Config::written_in_the_project`]);
    /// and a network's line in a machine of a project's own file by the
    /// field that file writes there, `network`, the project's network it is
    /// on (round 15), where a configuration of a single file writes the
    /// `name` of a network of its own; and `way_out` (Q-272), where it
    /// writes whether the internet is behind it. One way for a claim and an
    /// opening.
    pub fn attribute(&mut self, config: &Config) {
        if let Some(at) = self.at
            && let Some(written) = config.written_in_the_project(&self.field, at)
        {
            self.field = written;
            self.in_project = true;
        }
        if !of_a_project(config) || self.in_project {
            return;
        }
        let written = match self.field.as_str() {
            "networks.name" => "networks.network",
            "networks.internet" => "networks.way_out",
            _ => return,
        };
        written.clone_into(&mut self.field);
    }

    /// The file its line is in, said before it where that is not the
    /// machine's own: `atomos.project.yaml: domain:9:1`. By the project
    /// file's name, which is every project's, rather than by the path it was
    /// read at -- the claims are in the image, and an image does not depend
    /// on the directory it was built from.
    #[must_use]
    pub fn file(&self) -> String {
        if self.in_project {
            format!("{}: ", crate::project::FILE)
        } else {
            String::new()
        }
    }
}

/// Said as a failure names it: the file where it is the project's, the
/// field, and its line and column -- `atomos.project.yaml: domain:9:1` --
/// or the field and `-` for a default, and each declaration that decides the
/// claim with it after a comma: `files.from:6:11, files.replaces_atomos:8:23`
/// (docs/boot/testd.md).
impl std::fmt::Display for Origin {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.at {
            Some(at) => write!(formatter, "{}{}:{at}", self.file(), self.field)?,
            None => write!(formatter, "{}:-", self.field)?,
        }
        for (field, at) in &self.also {
            write!(formatter, ", {field}:{at}")?;
        }
        Ok(())
    }
}

/// Why a text is not an origin as [`Origin`]'s [`Display`](std::fmt::Display)
/// says one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error(
    "not an origin as docs/boot/testd.md says one: `<field>:<line>:<column>`, the project's \
     file before it and other declarations after a comma, or `<field>:-`"
)]
pub struct Unsaid;

/// An origin read back as it is said -- the one reader of the one form
/// [`Display`](std::fmt::Display) writes, which the claims file carries and
/// the daemon's answers repeat: what `atomos test` reads a claim's place by.
impl std::str::FromStr for Origin {
    type Err = Unsaid;

    fn from_str(said: &str) -> Result<Self, Unsaid> {
        let project = format!("{}: ", crate::project::FILE);
        let (in_project, said) = said
            .strip_prefix(&project)
            .map_or((false, said), |rest| (true, rest));
        let mut declarations = said.split(", ");
        let (field, at) = declaration(declarations.next().ok_or(Unsaid)?)?;
        let mut origin = Self {
            in_project,
            ..Self::written(field, at)
        };
        // A default is said alone, of no file.
        if at.is_none() && in_project {
            return Err(Unsaid);
        }
        for other in declarations {
            let (field, Some(at)) = declaration(other)? else {
                return Err(Unsaid);
            };
            origin.also.push((field.to_owned(), at));
        }
        if at.is_none() && !origin.also.is_empty() {
            return Err(Unsaid);
        }
        Ok(origin)
    }
}

/// One declaration of an origin: its field, and its place or `-`.
fn declaration(said: &str) -> Result<(&str, Option<Location>), Unsaid> {
    if let Some(field) = said.strip_suffix(":-") {
        return named(field).map(|field| (field, None));
    }
    // Counted from one, as `Display` writes a number: no sign, no leading
    // nought, and never nought itself.
    let number = |text: &str| -> Result<u64, Unsaid> {
        if text.starts_with('0') || !text.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(Unsaid);
        }
        text.parse().map_err(|_| Unsaid)
    };
    let (rest, column) = said.rsplit_once(':').ok_or(Unsaid)?;
    let (field, line) = rest.rsplit_once(':').ok_or(Unsaid)?;
    let at = Location {
        line: number(line)?,
        column: number(column)?,
    };
    named(field).map(|field| (field, Some(at)))
}

/// A field as an origin names it: a path of words, never empty.
fn named(field: &str) -> Result<&str, Unsaid> {
    if field.is_empty() || field.contains([':', ',', ' ']) {
        return Err(Unsaid);
    }
    Ok(field)
}

/// What to verify against the system.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Check {
    /// The file exists and its trimmed contents equal this value.
    FileEquals {
        /// Absolute path inside the image.
        path: String,
        /// The exact expected contents, trimmed of surrounding whitespace.
        content: String,
    },
    /// The memory the kernel estimates it can give without swapping
    /// (`MemAvailable`) is at least, or -- not `at_least` -- less than,
    /// this many bytes: an operator's `memory` test, compared and answered
    /// with the bytes found.
    MemoryAvailable {
        /// The bytes.
        bytes: u64,
        /// Whether it holds at the bytes or more, else below them.
        at_least: bool,
    },
    /// The space free to an unprivileged writer on the file system `path`
    /// is on is at least, or -- not `at_least` -- less than, this many
    /// bytes: an operator's `disk` test, compared and answered with the
    /// bytes found.
    SpaceAvailable {
        /// A path on the file system, inside the image.
        path: String,
        /// The bytes.
        bytes: u64,
        /// Whether it holds at the bytes or more, else below them.
        at_least: bool,
    },
    /// OpenZFS's ARC took the most `atomos-pools arc` derived for it: the
    /// adaptive cache's `c_max` in `/proc/spl/kstat/zfs/arcstats` is
    /// `share` per cent of `MemTotal` in whole bytes, and its `c_min` the
    /// least OpenZFS 2.4.5 derives beside that most (decision 0054). Read
    /// from the cache's own statistics, never from the module's parameter,
    /// which still shows a number OpenZFS ignored -- one below its floor of
    /// 64 MiB or not below all the memory (`arc.c`, `arc_init`).
    ArcLimits {
        /// The file cache's share of the memory, in per cent.
        share: u8,
    },
    /// The file system of `kind` seen at `point` -- the last mount the
    /// kernel's mount table names there -- has `option` among its own
    /// options, its superblock's, the word whole (`atomos_mounts`'s one
    /// parser of the table, on the daemon's side): asked of the mount and
    /// not of the table's text, which a volume's place or label could make
    /// hold.
    MountOption {
        /// Where the file system is mounted.
        point: String,
        /// Its type, as the table names it: `cgroup2`.
        kind: String,
        /// The option: `favordynmods`.
        option: String,
    },
    /// The file exists and contains this substring.
    FileContains {
        /// Absolute path inside the image.
        path: String,
        /// The substring that must appear.
        needle: String,
    },
    /// The path is there, and of this kind.
    ///
    /// Asked of the filesystem rather than of a command: `test -e` prints
    /// nothing whether the path is there or not, and a claim judged by what a
    /// command prints could not have failed.
    PathIs {
        /// Absolute path inside the image.
        path: String,
        /// What it has to be.
        kind: PathKind,
    },
    /// The path is a symlink whose target ends with this suffix.
    SymlinkTargetEndsWith {
        /// Absolute path inside the image.
        path: String,
        /// The suffix the target must end with.
        suffix: String,
    },
    /// Running this command yields output containing this substring,
    /// whatever its exit status: `systemctl is-enabled` answers `disabled`
    /// and exits 1, and that answer is the one asked for. So the needle has
    /// to be the whole answer -- `ActiveState=active`, not `active`, which
    /// "inactive" holds too.
    CommandOutputContains {
        /// Argument vector, without a shell.
        argv: Vec<String>,
        /// The substring the output must contain.
        needle: String,
    },
    /// Running this command works, and its output does **not** contain this
    /// substring. The negative half of a claim is a check like any other --
    /// and one only a command that worked can answer: a failed command
    /// prints its error, and an error that lacks the needle says nothing.
    CommandOutputExcludes {
        /// Argument vector, without a shell.
        argv: Vec<String>,
        /// The substring the output must not contain.
        needle: String,
    },
    /// Running this command exits with status 0.
    ///
    /// For the claims whose answer is yes or no -- a line that is exactly
    /// there, an element that is not in a set -- which a substring of the
    /// output answers only approximately: `allowusers bob` is in
    /// `allowusers bobby`.
    CommandSucceeds {
        /// Argument vector, without a shell.
        argv: Vec<String>,
    },
    /// An attack (decision 0152): running this command, which freezes,
    /// kills or starves the workload -- or a part of the machine standing
    /// above its base -- to prove the rest keeps serving, exits with status
    /// 0. A kind of test of its own, asked only in the attack round, after
    /// every other claim of a start that asks for it, each attack once the
    /// machine is back as it was before the last.
    Attack {
        /// What it takes besides: on a member of a site's cluster, this
        /// server's voter, as k3s is the workload's (decision 0148).
        takes: Takes,
        /// Argument vector, without a shell.
        argv: Vec<String>,
    },
    /// Running this command fails, and what it complained of -- its standard
    /// error, never its output -- contains this substring.
    ///
    /// For the claims whose answer is a refusal, which a command says where
    /// it says an error: the system bus refusing a caller, as `busctl` says
    /// it (`Access denied`). A command that worked was refused nothing, and
    /// one that failed for another reason -- a program missing, a service
    /// gone -- says something else, so the needle is the refusal's own
    /// words.
    CommandRefused {
        /// Argument vector, without a shell.
        argv: Vec<String>,
        /// The substring its complaint must contain.
        needle: String,
    },
    /// `AppArmor` refused nothing in this boot, as the kernel's own audit
    /// records in the journal say -- none forged by a process counted, none
    /// a breaker declared counted while it was broken -- and the kernel lost
    /// none of its records (roadmap M4.97): the test daemon's own reading,
    /// never a script's.
    NothingDenied,
    /// The kernel's `AppArmor` policy holds the profile of this name in
    /// enforce mode: its line of the policy's own list
    /// (`/sys/kernel/security/apparmor/profiles`), `<name> (enforce)`, the
    /// name whole (roadmap M4.9) -- read by the test daemon itself.
    ProfileEnforced {
        /// The profile's name: the unit's it confines, without `.service`.
        profile: String,
    },
    /// A port answers when approached from this network.
    ///
    /// Checked from outside the guest, on the simulated network, because
    /// asking the host whether it is listening is not the same question.
    PortReachableFrom {
        /// The logical network to approach from.
        network: String,
        /// The network whose address of this machine is approached. Not
        /// always the one approached from: a resolver serving one network and
        /// closed to another is the same port on two addresses, and a claim
        /// that did not say which would contradict its sibling.
        on: String,
        /// The port, with its protocol: a resolver and a clock answer on UDP,
        /// and a TCP connection to either says nothing about them.
        port: Port,
    },
    /// A port does **not** answer when approached from this network.
    ///
    /// Every service produces one of these for every network it was *not*
    /// declared reachable from. These are the checks that catch an opening
    /// nobody asked for, and there are more of them than positive ones.
    PortNotReachableFrom {
        /// The logical network to approach from.
        network: String,
        /// The network whose address of this machine is approached.
        on: String,
        /// The port, with its protocol.
        port: Port,
    },
    /// The file exists with exactly these permission bits.
    FileMode {
        /// Absolute path inside the image.
        path: String,
        /// Permission bits, normalised from whatever notation was written.
        bits: u32,
    },
    /// The path's access control list holds this entry, as `getfacl` writes
    /// it: `group:adm:r-x`.
    FileAcl {
        /// Absolute path inside the image.
        path: String,
        /// The entry.
        entry: String,
    },
    /// The file's permission bits are the ones its source gives it: `0755`
    /// where the source's owner may execute it, `0644` otherwise.
    ///
    /// Derived when no mode was declared, because which of the two it is
    /// depends on the source, which the derivation does not read (§13). Like
    /// [`Check::FileMatchesSource`] it needs the build tree, and reports as
    /// not run without it rather than as passed.
    FileModeFromSource {
        /// Absolute path inside the image.
        path: String,
        /// Source path, as written in the configuration.
        source: String,
    },
    /// The file exists and is owned by this user.
    FileOwner {
        /// Absolute path inside the image.
        path: String,
        /// Owning user name.
        owner: String,
    },
    /// The file exists and belongs to this group.
    FileGroup {
        /// Absolute path inside the image.
        path: String,
        /// Owning group name.
        group: String,
    },
    /// No password opens the account: its entry in `/etc/shadow` holds a
    /// password field that begins with `!` or `*`, which no hash `crypt(3)`
    /// writes -- what `passwd -S` called locked, read from the file by the
    /// test daemon itself, since no image carries `passwd` (decision 0325).
    /// An empty field, which lets a login with no password in, a hash and
    /// an account the file has no entry for fail it.
    PasswordLocked {
        /// The account's name.
        account: String,
    },
    /// A directory's contents match the tree it was declared to be copied
    /// from, with the dot-file answer that was given.
    ///
    /// One claim for a whole tree rather than one per file, because the
    /// derivation cannot read a tree without making the expectation set depend
    /// on the machine that derived it (§13). Like [`Check::FileMatchesSource`]
    /// it needs the build tree, and reports as not run without it.
    TreeMatchesSource {
        /// Absolute path inside the image.
        path: String,
        /// Source path, as written in the configuration.
        source: String,
        /// Whether names beginning with a dot were copied.
        dot_files: bool,
    },
    /// The file's contents match the source it was declared to be copied from.
    ///
    /// This is the only check that needs something outside the image: the
    /// build tree the configuration came with. Running `atomos test` against
    /// an image on a machine that does not have that tree reports it as not
    /// run, in the same sense as a skipped pipeline stage — never as passed.
    FileMatchesSource {
        /// Absolute path inside the image.
        path: String,
        /// Source path, as written in the configuration.
        source: String,
    },
    /// A time request sent to this address gets the clock's answer to it.
    ///
    /// Answered, not synchronised: a clock that has nobody to ask yet still
    /// answers, saying it is not synchronised, and whether it is is a question
    /// about the networks it asks rather than about this machine (Q-091).
    ClockAnswers {
        /// The address, as this machine has it on the network it serves.
        address: String,
    },
    /// This machine's clock, asked from `network` over NTS (RFC 8915) as a
    /// client there asks, is served authenticated and true.
    ///
    /// A key exchange on `port` of this machine's address on `network`,
    /// naming `name`, under a certificate the instance's root vouches for, as
    /// [`Check::Certified`] asks; then a time request with one of its
    /// cookies. It holds where the answer is authenticated -- the request's
    /// unique identifier back, its authenticator opened under the
    /// server-to-client key -- its leap indicator not the alarm (3), its
    /// stratum 1 to 15 (RFC 5905: 1 is a server synchronised to a reference
    /// clock, as a virtual machine on its hypervisor's), its root distance
    /// -- half its root delay and its root dispersion -- within `MAXDIST`,
    /// 1 s (RFC 5905 section 7.2), and its time within that root distance,
    /// and the measurement's own bound, of the prober's true clock. A server
    /// whose clock keeps no time answers with the alarm and fails it.
    NtsServed {
        /// The network it is asked from, at this machine's address there.
        network: String,
        /// The name the key exchange is to be served a certificate for.
        name: String,
        /// The port its keys are agreed on.
        port: u16,
    },
    /// Traffic sent from one network reaches the other, through this host.
    ///
    /// Exercised from the simulated networks rather than by reading the
    /// ruleset: a chain that looks right and a packet that arrives are
    /// different claims, and only the second one matters.
    RoutesFrom {
        /// The source network.
        from: String,
        /// The destination network.
        to: String,
    },
    /// A port of a host on one network answers from the other, through this
    /// host: what a route narrowed to ports lets through.
    ///
    /// Not [`Check::PortReachableFrom`] on the destination network's name,
    /// which approaches this machine's own address there and asks its input
    /// chain: what a route allows is forwarded to somebody else.
    ForwardsPort {
        /// The source network.
        from: String,
        /// The network the answering host is on.
        to: String,
        /// The port.
        port: Port,
    },
    /// This machine's address on a network answers an echo sent from it --
    /// or, where not `answered`, does not (Q-255).
    ///
    /// Asked as a client there asks it, by the prober: what the kernel would
    /// answer and what the ruleset lets reach it are two questions, and only
    /// the second is this one.
    EchoAnswered {
        /// The network asked from, and the one whose address is asked.
        network: String,
        /// Whether it is to be answered.
        answered: bool,
    },
    /// An echo sent from one network to a host on the other is answered,
    /// through this host -- or, where not `answered`, is not.
    ///
    /// Asked as a host on the network pings, because what crosses for a
    /// connection and what crosses for an echo are two rules, and a route
    /// that carries one need not carry the other.
    Echoed {
        /// The network the echo is sent from.
        from: String,
        /// The network the answering host is on.
        to: String,
        /// Whether it is to be answered.
        answered: bool,
    },
    /// Under a flood of SYNs from forged sources at this TCP port of this
    /// machine's address on a network the internet reaches into, the SYN
    /// proxy answers them -- its SYN-ACK offers the one byte of window the
    /// firewall writes ([`crate::filtering::PROXIED_WINDOW`]), where a
    /// listening socket's offers its receive window, and the window scale
    /// `scale` -- and keeps no client of the prober's own out.
    Synproxied {
        /// The network asked from, and the one whose address is asked.
        network: String,
        /// The port.
        port: Port,
        /// The window scale the proxy announces.
        scale: u8,
    },
    /// A SYN under no flood, at this TCP port of this machine's address on a
    /// network the internet reaches into, is answered by the listening
    /// socket itself -- its SYN-ACK offers a window -- with the window scale
    /// `scale`: the one the SYN proxy announces in its stead under a flood,
    /// and does not rewrite.
    WindowScaled {
        /// The network asked from, and the one whose address is asked.
        network: String,
        /// The port.
        port: Port,
        /// The window scale the listener is to announce.
        scale: u8,
    },
    /// A SYN sent from a network, to this machine's address there at the
    /// port, whose source is the prober's address on another network of the
    /// machine's, is dropped as it arrives: no answer reaches that other
    /// network -- where an honest SYN there is answered.
    Unspoofed {
        /// The network it is sent from.
        network: String,
        /// The network whose address it is forged as.
        forged: String,
        /// A TCP port this machine answers on `network`.
        port: Port,
    },
    /// A handshake from a bogon, 192.0.2.66, to this machine's address on a
    /// network the internet reaches into, which the internet routes to, is
    /// refused -- where one from the prober's own address is answered.
    BogonRefused {
        /// The network asked from, and the one whose address is asked.
        network: String,
        /// A TCP port this machine answers there.
        port: Port,
    },
    /// The kernel, running the image's own XDP ingress program on frames
    /// the daemon makes (decision 0086), gives each the verdict the program
    /// is for: drops a martian source and TCP flags no stack sends, as the
    /// ruleset's early chain does; holds a client's DHCP messages to their
    /// budget per source and a flood of newcomers to theirs per port; lets
    /// a frame with a VLAN tag and an ordinary one through; lets an owner
    /// whose address a flood borrowed through again within one of its
    /// budget's intervals and a second time within two -- and says what a
    /// frame costs it and when each owner was let through.
    IngressVerdicts,
    /// The XDP program the kernel runs on the port of `interface` -- the
    /// interface itself, or the one a VLAN's is on -- is the image's ingress
    /// program: its tag is the tag the kernel gives the image's object.
    IngressAttached {
        /// The interface, a network's.
        interface: String,
    },
    /// The live XDP ingress program judges a frame tagged with `vlan` that
    /// arrives on each interface the frames of `interface`'s network are
    /// judged on -- its port, or each card of the bond it is on -- as the
    /// network's, numbered `number`: a DHCP discovery from a made-up source
    /// leaves a newcomer's record under that number (decision 0086).
    IngressJudged {
        /// The interface, a network's that arrives tagged.
        interface: String,
        /// The network's number, as its attachment carries it.
        number: u32,
        /// The VLAN it arrives tagged with.
        vlan: u16,
    },
    /// The live ingress program, run on a DHCP server's offer to a client
    /// and a client's discovery tagged `vlan` -- a VLAN the port does not
    /// carry -- as arriving on each interface the network of `interface`
    /// arrives on untagged, drops each, and lets the offer through untagged
    /// (decision 0086, measurement 0487): the program runs before every
    /// packet socket of the network's.
    IngressUncarried {
        /// The interface, a network's that arrives untagged.
        interface: String,
        /// A VLAN no network of the machine's arrives tagged with.
        vlan: u16,
    },
    /// The Kea of `interface`'s network serves it as the ingress program
    /// protects it (decision 0086): where the kernel has it, the Kea of the
    /// network runs, started after the network's unit attached the
    /// program, holds a packet socket on it, and the network's statement
    /// names the port the program judges it on; where the kernel has it
    /// not, its Kea does not run, and the boot's assessment said the
    /// interface missing as a fault of the hardware, critically.
    IngressServed {
        /// The interface, a network's that Kea serves.
        interface: String,
    },
    /// Every network's Kea holds packet sockets on its own network's
    /// interface alone; then the state in which Kea 2.6.3 took another
    /// network's interface is made (keavlan): the VLAN `interface` taken
    /// down, the Kea of `beside` started with its DHCP port held by the
    /// daemon, so that it cannot open it and keeps trying, the VLAN brought
    /// up once that Kea has tried -- an interface made after it started --,
    /// and the Kea of `interface` stopped for longer than a Kea waits
    /// between tries. Meanwhile no Kea holds a socket on `interface`. Then
    /// both are put back, whether it held or not: the port let go, the Kea
    /// of `beside` started again, the Kea of `interface` started again;
    /// each holds its socket on its own interface alone, and every other
    /// network's ran on undisturbed.
    DhcpRestarted {
        /// The interface, a VLAN's that Kea serves beside another network.
        interface: String,
        /// The script, run by `sh -c` as root, that takes the VLAN down.
        taking_down: String,
        /// The script that brings it up again: another interface.
        bringing_up: String,
        /// The script that stops its Kea.
        stopping: String,
        /// The script that starts it again.
        starting: String,
        /// The other network, whose Kea is kept trying its sockets.
        beside: Beside,
    },
    /// The card `interface` is on taken off its bus and found again, as a
    /// card plugged in while the machine runs: while it is gone, the Kea of
    /// each of `networks` -- those that arrive on the card -- stops, and
    /// every other network's runs on undisturbed; once it is back, the
    /// program runs on its new port, and each of those networks' Kea,
    /// started again after its network's unit attached the program, holds a
    /// packet socket on its interface (decision 0086).
    IngressLatePort {
        /// The interface, a network's that Kea serves on a card of its own.
        interface: String,
        /// Every network Kea serves that arrives on the card, `interface`'s
        /// own among them.
        networks: Vec<String>,
    },
    /// The VLAN `interface` taken down and made again by NetworkManager, its
    /// port staying: another interface, at another index. The network's
    /// unit starts again once it is there, and the network's Kea, started
    /// again after it, holds a packet socket on the new interface, which
    /// the program still judges on its port (decision 0086).
    IngressVlanRemade {
        /// The interface, a VLAN's that Kea serves.
        interface: String,
        /// The script, run by `sh -c` as root, that has NetworkManager take
        /// it down and make it again.
        remaking: String,
    },
    /// Once the machine has settled, no process of atomos's units but the
    /// daemon's own holds `CAP_BPF`, and the units that load and attach the
    /// ingress program have no process left (decision 0086).
    IngressPrivilegeUnheld,
    /// One of the services that look after the pool `pool` -- its scrub,
    /// its trim, the check of its devices' health, the watch of its room
    /// -- run to its end, `service`, where the pool is imported, and ended
    /// well: started once in an asking as systemd's job model runs it --
    /// never a second start while a job of it is queued or running, its
    /// end systemd's `JobRemoved`, how its run ended its `Result` and
    /// `ExecMainStatus` -- every ask after within that asking answered from
    /// that run (roadmap M19.47), so that a claim asked again while it
    /// fails never meets systemd's start limit and fails for its own
    /// reason.
    PoolServiceRuns {
        /// The pool, which is to be imported.
        pool: String,
        /// The oneshot service, `atomos-<what>-<pool>.service`.
        service: String,
    },
    /// The reader of the machine's hardware, `unit`, started again -- a
    /// oneshot, which ends before it is asked -- ends well, and its record
    /// at `record` is what the same reader reads of the machine outside the
    /// unit's confinement, line for line (decision 0099): the confinement
    /// hides nothing the reader needs, whatever version of the machine's is
    /// proven or not, and the unit holds the machine to the floor its image
    /// carries (decision 0099 as amended 2026-12-26).
    HardwareSeen {
        /// The reader's unit.
        unit: String,
        /// Where it records what it read.
        record: String,
    },
    /// The memory the service `unit` has taken at its most since it
    /// started -- its control group's `memory.peak`, every process of it
    /// counted, or its `subgroup`'s where it delegates its group and its own
    /// processes run there -- is no more than `most` bytes: what the image's
    /// hardware requirements say it needs at the least (Q-505), answered
    /// with the peak, measured (decision 0148).
    MemoryPeak {
        /// The service, as systemd names its unit.
        unit: String,
        /// The subgroup of its group its own processes run in
        /// (`DelegateSubgroup=`), whose peak is asked: the groups it makes
        /// beside it for others -- a container host's pods -- not counted;
        /// none for the whole group.
        subgroup: Option<String>,
        /// The most bytes it may have taken.
        most: u64,
    },
    /// A flood of DHCP discoveries for made-up hardware addresses, sent on
    /// `network` as `flood` says, is answered within the newcomers' budgets,
    /// while a client asking at the same time gets its lease.
    DhcpFloodWithstood {
        /// The network the flood is sent on, which Kea serves.
        network: String,
        /// How its frames are sent.
        flood: Flood,
    },
    /// The DHCP server of `served`, a network that arrives untagged on a
    /// port, hears nothing of `from`, a VLAN on the same port: a discovery
    /// and a request naming `served`'s server, sent tagged with `from`'s
    /// VLAN as a host there sends them, are never answered by `served`'s
    /// server, which answers a discovery sent untagged from the same card,
    /// and are answered by `from`'s own (roadmap M5.270, measurement 0487).
    DhcpAlone {
        /// The VLAN the messages are sent on, which Kea serves.
        from: String,
        /// The network arriving untagged on the same port, which Kea serves.
        served: String,
    },
    /// What a device on `announcer` announces of itself by `protocol`
    /// reaches the clients of `listener` through the machine's reflector
    /// (roadmap M5.68) only where they may reach what it announces: `seen`,
    /// announced there, is passed into `listener`, re-sent from the
    /// machine's address on it -- by multicast DNS with its service's SRV,
    /// TXT and the target's A record, by SSDP its announcement and its
    /// answer to a search asked from `listener` -- and `unseen`, announced
    /// beside it, is not; by SSDP an Internet Gateway Device announced at
    /// `seen`'s port is never passed either.
    ///
    /// Asked as devices on the two networks meet: what the reflector's
    /// table allows says only what it should pass.
    Reflected {
        /// The discovery protocol announced by.
        protocol: Discovery,
        /// The network the announcements are made on.
        announcer: String,
        /// The network whose clients listen, and search.
        listener: String,
        /// What is announced and is to be passed, if anything is.
        seen: Option<Announced>,
        /// What is announced and is not to be passed, if anything is.
        unseen: Option<Announced>,
    },
    /// A flood of multicast DNS announcements of `announced` from one
    /// device on `announcer` is passed into `listener` no more often than
    /// the reflector's budget for one sender lets through (roadmap M5.68),
    /// and at least once, while another device's announcement of it during
    /// the flood is still passed.
    ReflectedUnderFlood {
        /// The network the flood is sent on.
        announcer: String,
        /// The network the reflections are heard on.
        listener: String,
        /// What both devices announce, which the listener may reach.
        announced: Announced,
    },
    /// A handshake from afar -- an address of the internet's beyond the
    /// network, which the prober holds there for the while -- to this
    /// machine's address on one of its several ways out, is answered by
    /// that way out, whichever is first (Q-272): the reverse-path check asks
    /// that one's table, and the answer leaves by it.
    AnsweredAfar {
        /// The way out asked from, and the one whose address is asked.
        network: String,
        /// A TCP port this machine answers there.
        port: Port,
    },
    /// A name, asked from a network of this machine's resolver at its
    /// address on another or the same, is answered with an address -- or is
    /// not ([`NameFrom`]).
    ///
    /// Asked as a client on the network asks, of the world the prober
    /// serves: what a name comes to is what the resolver passes on, which
    /// its configuration only says it should.
    Resolves(NameFrom),
    /// A page, asked from a network as a browser there asks it, of this
    /// machine's address on another or the same, is answered with a status
    /// -- holding a text, where it says -- or is answered otherwise
    /// ([`PageFrom`]).
    ///
    /// Asked as a browser asks: what a page says is what the server sends,
    /// which nothing in its configuration does.
    Page(PageFrom),
    /// A site, asked from a network on its port as a client asks, is served
    /// with a certificate for its name that the world's root or the
    /// instance's trusts -- or with one neither does ([`CertFrom`]).
    ///
    /// Asked as a client meets the site: what a certificate is trusted by is
    /// the client's roots, which the machine does not hold.
    Certified(CertFrom),
    /// The unit logged a line, since the machine started, that is what
    /// [`LoggedBy`] says -- or, where not `logged`, none.
    ///
    /// Asked of the journal on the machine, as `journalctl` reads it: a line
    /// a unit wrote is in the journal once journald read it, which the
    /// machine settled has.
    Logged(LoggedBy),
    /// A test's steps (decision 0277 §3, roadmap M3.152), each by its
    /// role ([`atomos_test_world::steps::Role`]): each a claim of its own, `<id>/<number>`, done and asked by
    /// `atomos test` one after the other in a world of the test's own, and
    /// never in a round of the daemon's -- the claim held where every step
    /// did.
    ///
    /// Asked by the run, which alone can start the machine's world again
    /// and do what a step does to it: the daemons say it is asked
    /// elsewhere.
    Steps(Vec<atomos_test_world::steps::Role>),
    /// An act among a test's steps ([`Action`]), done by `atomos test` in
    /// the test's world -- done, and the machine settled again after it,
    /// where it holds.
    ///
    /// Done by the run, as a person would do it to the machine: the daemons
    /// say it is asked elsewhere.
    Act(Action),
    /// This machine's clock, at its address on `on`, answers a time request
    /// sent from `network` -- or, where not `answered`, does not.
    ///
    /// Asked as a client on the network asks, with a request of its own:
    /// a port that is open says nothing of what answers on it.
    Clocked {
        /// The network it is asked from.
        network: String,
        /// The network whose address of this machine is asked.
        on: String,
        /// Whether it is to answer.
        answered: bool,
    },
    /// This class's device and another of its class on `network`, booted
    /// beside it, are answered there by the network's router as two: each
    /// address by a name, and not the same name (round 15, a class as a
    /// sample of two).
    ///
    /// Asked from the network, of both devices' addresses, as the router
    /// answers them: a name is one lease's, the first to ask for it while
    /// that lease lasts, and a second device of the same name is answered
    /// by none -- in whichever order they asked.
    Apart {
        /// The network the two are on.
        network: String,
    },
    /// What the atomos Network Manager's model holds of the link `link`'s
    /// neighbours (REQ-NET-809): whether a neighbour that describes itself
    /// as the prober on `network` -- the test world's LLDP agent on that
    /// network's wire (docs/boot/testd.md) -- is among them, as the model's
    /// `Subscribe` answers root. Told: the link's engine heard it on its
    /// card, and the reconciler took what the engine told; not told: what
    /// another card hears never reaches this link.
    NeighbourTold {
        /// The link whose neighbours are asked.
        link: String,
        /// The network whose prober the neighbour describes itself as.
        network: String,
        /// Whether it is to be among them.
        told: bool,
    },
    /// A client on `network` asking DHCP for the name `name` -- its first
    /// label, which the network qualifies -- is not given it: the
    /// network's resolver answers `name` with none of that client's
    /// addresses, whether `name` is the one the network qualifies the label
    /// to or another, such as a public name under the instance's domain.
    /// Where it has a `holder`, that client asked for it first, and keeps
    /// it while its lease lasts.
    ///
    /// Asked as a client asks, from hardware addresses of the prober's own
    /// ([`ASKING`]), each lease given back after: what a client is named is
    /// what the router does, and nothing its files say.
    NameRefused {
        /// The network the client is on.
        network: String,
        /// The whole name asked of the resolver, whose first label the
        /// client asks DHCP for.
        name: String,
        /// The hardware address of the client that is not given it.
        asking: String,
        /// The hardware address of the client that holds it first, where
        /// another does.
        holder: Option<String>,
    },
    /// The resolver reloaded -- `systemctl reload` of its unit, as an
    /// operator reloads it -- still answers `name` once systemd's queue
    /// holds no job of the service that names the leases: the reload
    /// propagated to that service, which told the resolver every name
    /// again. `name` is a lease's: a client on `network`, of the prober's
    /// own hardware address `asking` ([`ASKING`]), asks DHCP for its first
    /// label and keeps the lease, and holds once the router's resolver
    /// answers `name` with its address; then `atomos test` tells the
    /// machine `reloaded <name>`, which reloads the resolver and asks it
    /// again (decision 0076).
    ///
    /// Asked of both machines in turn: a lease is a client's, which only
    /// the prober is; a reload is the machine's.
    NamesReloaded {
        /// The network the client is on.
        network: String,
        /// The whole name, whose first label the client asks DHCP for.
        name: String,
        /// The hardware address of the client that keeps it.
        asking: String,
    },
    /// A client on `network` is handed an address there by this machine,
    /// within `within` -- `any`, or a run of addresses `first-last` -- or,
    /// where not `answered`, is handed none within it.
    ///
    /// Asked as a client asks, for an address of its own: what a client is
    /// handed is what the server does, and nothing its configuration says.
    Leased {
        /// The network the client is on.
        network: String,
        /// Where the address is to be.
        within: String,
        /// Whether it is to be handed one.
        answered: bool,
    },
    /// The ports that answer at this machine's address on `on`, asked from
    /// `network` -- every TCP port, the UDP ones a scanner can tell, and
    /// DHCP's, asked as a client asks where `network` is `on` -- are `ports`
    /// and no others; or, where not `answered`, none of them.
    ///
    /// Asked as the internet asks, by scanning: what answers is what a
    /// stranger finds, whatever the ruleset was meant to say.
    Exposed {
        /// The network it is asked from.
        network: String,
        /// The network whose address of this machine is asked.
        on: String,
        /// The ports.
        ports: Vec<Port>,
        /// Whether they are to be the ones that answer -- else to be closed.
        answered: bool,
    },
    /// A TCP port at this machine's address on `on`, asked from `network`,
    /// speaks TLS -- whatever its certificate -- or, where not `answered`,
    /// answers in the clear.
    Encrypted {
        /// The network it is asked from.
        network: String,
        /// The network whose address of this machine is asked.
        on: String,
        /// The port.
        port: Port,
        /// Whether it is to speak TLS.
        answered: bool,
    },
    /// An auditor run from `network` against this machine's address on `on`
    /// -- the prober's SSH auditor for `ssh`, the TLS checker for a server by
    /// its name -- finds nothing weak; or, where not `answered`, finds
    /// something.
    Audited {
        /// The network it is asked from.
        network: String,
        /// The network whose address of this machine is asked.
        on: String,
        /// `ssh`, or a TLS server's name.
        target: String,
        /// Whether it is to find nothing.
        answered: bool,
    },
    /// The SSH server on this machine's address on `on`, audited from
    /// `network` by the prober's SSH auditor, offers nothing it counts weak:
    /// no key exchange, host key, cipher, MAC or compression outside the
    /// narrow list it holds a server to (Q-144; docs/boot/testd.md, "An SSH
    /// server, audited").
    ///
    /// Asked from outside, as a client asks: what a server offers is what it
    /// says to whoever connects, and its configuration file is only what it
    /// was told to say.
    SshAudited {
        /// The logical network to audit from.
        network: String,
        /// The network whose address of this machine is audited.
        on: String,
    },
    /// The SSH server at this machine's address on `on`, connected to from
    /// `network`, identifies itself on the wire with neither Debian's name
    /// nor a package revision: the first line it sends every client, before
    /// anything is agreed, is `SSH-2.0-OpenSSH_<version>` and no more
    /// (roadmap M18.55, REQ-IMAGE-363; docs/boot/testd.md, `ssh-identified`).
    /// The software and its version stay: they are the protocol's, by which
    /// clients choose their workarounds (RFC 4253, section 4.2).
    SshIdentified {
        /// The logical network to connect from.
        network: String,
        /// The network whose address of this machine is connected to.
        on: String,
    },
    /// A TLS server of this machine's -- the keys of its clock -- at its
    /// address on `on`, asked from `network` as a client meets it, holds to
    /// atomos's narrow idea of safe (Q-249): TLS 1.3 agreed and nothing
    /// older; the key agreed in the post-quantum hybrid with a client that
    /// offers it, and X25519 with one that does not (decision 0066); no
    /// suite with a short tag, no group under 128 bits; a
    /// certificate for the name, within its lifetime, of a key strong
    /// enough, signed with neither SHA-1 nor MD5, and chained to the root
    /// its clients trust where the prober holds it -- for a server of the
    /// internal CA's, the instance's root, which a test is handed from the
    /// keys directory (Q-198) ([`TlsFrom`]).
    ///
    /// Asked from outside, as a client meets the server: what is served is
    /// what a client sees, not what a configuration says.
    TlsAudited(TlsFrom),
    /// A TCP port at this machine's address on `on`, asked from `network`,
    /// answers a connection `within` milliseconds -- the middle of five
    /// connections -- or, where not `answered`, takes longer (Q-256).
    ///
    /// Asked from outside, as a client waits: what the machine is quick at
    /// is what a client meets.
    Latency {
        /// The network it is asked from.
        network: String,
        /// The network whose address of this machine is asked.
        on: String,
        /// The port.
        port: Port,
        /// How long a connection may take, in milliseconds.
        within: u64,
        /// Whether it is to answer within that -- else to take longer.
        answered: bool,
    },
    /// The device `peer` of the network `network`, as the prober stands
    /// where it does with the file the build handed it (Q-159): its
    /// handshake made with this machine, from the internet -- the machine
    /// took its key, and its file names the machine's -- or, where `out`,
    /// the world reached through the tunnel, this machine its way out
    /// (Q-197).
    ///
    /// Asked from outside, as the device: what it gets with its own file is
    /// what the machine lets in, and nothing the machine says of itself.
    JoinedAs {
        /// The network the device joins.
        network: String,
        /// The device, by its name.
        peer: String,
        /// Whether what is asked is the world, through the tunnel.
        out: bool,
    },
    /// The account `account` logs in over SSH from `network`, at this
    /// machine's address there, with the key the build made it (Q-159): its
    /// private half from the keys directory, as the operator logs in with it.
    ///
    /// Asked from outside, as the operator logs in: what sshd lets in is what
    /// a client gets, and nothing a file says.
    LogsIn {
        /// The network it is asked from.
        network: String,
        /// The account, by its name.
        account: String,
    },
    /// The account `account`'s login over SSH from `network`, made as
    /// [`Check::LogsIn`]'s is but as a person logs in -- on a terminal,
    /// running no command -- is greeted with `greeting`: what it shows
    /// before its shell's prompt holds the text whole.
    ///
    /// Asked from outside, as a person meets it: what a login shows is what
    /// the server and its session say to a client, whichever program says
    /// it, and nothing a file says.
    Greets {
        /// The network it is asked from.
        network: String,
        /// The account, by its name.
        account: String,
        /// The text the login is to show, its lines ended by `\n`.
        greeting: String,
    },
    /// The record of `domain` at the provider it is kept with (Q-135): the
    /// machine's public address, as the world sees it -- put there by an
    /// update the provider took, which only the right secret makes.
    ///
    /// Asked of the provider, which the prober stands for in a test: what
    /// the world finds under the name is what it was told, and nothing the
    /// machine says it told it.
    Kept {
        /// The name kept: the instance's domain.
        domain: String,
    },
    /// Asked on a network's wire as a host there asks for a neighbour:
    /// whether this machine answers for `address` -- with the hardware
    /// address it answers for its own there -- or does not.
    ///
    /// Asked from the wire because the answer is what a host there gets, and
    /// what the machine's tables say is only what it was told to say.
    AnswersFor {
        /// The network whose wire it is asked on.
        network: String,
        /// The address asked for: not this machine's own.
        address: String,
        /// Whether this machine is to answer for it.
        answered: bool,
    },
    /// A `WireGuard` device answers on `port`, as the kernel holds it --
    /// read by the daemon over WireGuard's generic family (roadmap M21.10),
    /// never by `wg`, which no product image carries (the prober's alone,
    /// the test world's device). Broken by its kind: the device
    /// moved to `another` port, one no tunnel of the machine answers on, and
    /// back.
    WireguardListens {
        /// The device.
        device: String,
        /// The port it answers on.
        port: u16,
        /// The port its breaking moves it to.
        another: u16,
    },
    /// A `WireGuard` device holds a private key, as the kernel says by the
    /// public key beside it. Broken by its kind: the key taken away, and put
    /// back as the kernel held it -- in the daemon's memory alone, never
    /// written anywhere.
    WireguardKeyed {
        /// The device.
        device: String,
    },
    /// A `WireGuard` device lets a peer in from `allowed`: the peer of `key`
    /// (base64, as `wg` prints it), or any peer where none; `exactly` where
    /// it may send from those prefixes and no other, else from each of them
    /// among its own. Broken by its kind: the peer taken away, and put back
    /// as the kernel held it.
    WireguardPeer {
        /// The device.
        device: String,
        /// The peer's public key; none for any peer.
        key: Option<String>,
        /// Whether its prefixes are these and no other.
        exactly: bool,
        /// The prefixes, each `<address>/<length>`.
        allowed: Vec<String>,
    },
    /// A client of a network whose clients are kept apart reaches this
    /// machine's TCP port there and has what it sends acknowledged -- asked
    /// as a client that takes the latest answer to its question for a
    /// neighbour does, as Windows and macOS do where Linux keeps the first,
    /// and after a moment longer than a proxy's answer waits (Q-492, the
    /// coordinator's decision of 2026-12-22).
    ///
    /// Asked by the prober from the network, with the network's provider
    /// beside the machine: what a connection meets is the path, and a
    /// provider that answers for the machine's address sends the client one
    /// way through itself while the machine answers past it -- a handshake a
    /// scan sees completed, and data its tracking drops, which only bytes
    /// acknowledged tell.
    ReachedApart {
        /// The network asked from, and the one whose address of this
        /// machine is asked.
        network: String,
        /// The TCP port this machine opens there.
        port: Port,
    },
    /// This machine, a client of `network`, whose provider keeps its
    /// clients apart, says a device that reaches it directly there as an
    /// isolation leak (research network-isolation §6.5, roadmap M5.74):
    /// the journal catalogue's `isolation-leak`, said by the observer's
    /// present run.
    ///
    /// Asked of the machine itself, with a neighbour written where a
    /// device that reaches it directly leaves one -- in its neighbour table,
    /// under a hardware address of its own -- and the provider's address
    /// resolved, which the rule judges every other neighbour by: no device
    /// on a test's wire is bound to reach the machine before the claim is
    /// asked, and the claim is about what the machine says of one that
    /// does. Whether a switch keeps its ports apart is the wiring's, which
    /// a test's switch does not.
    IsolationLeakSaid {
        /// The network.
        network: String,
        /// The provider's address on it.
        provider: String,
    },
    /// Traffic sent from one network does **not** reach the other.
    ///
    /// Derived for every ordered pair of declared networks that no rule
    /// permits, which is most of them. Everything not written is denied, and
    /// this is what turns that sentence into something checkable.
    DoesNotRouteFrom {
        /// The source network.
        from: String,
        /// The destination network.
        to: String,
        /// The port it does not cross on, where an operator's test names
        /// one. Absent, nothing crosses at all.
        port: Option<Port>,
    },
    /// Where the kernel routes a packet, each of `asked` asked of its rules
    /// and tables as the packet itself would be (`RTM_GETROUTE`, answered by
    /// the route that matched): never by `ip`'s reading of it, never of a
    /// table the claim chooses. Every lookup must hold.
    Routed {
        /// The lookups.
        asked: Vec<RouteAsked>,
    },
    /// What the machine sends by `link` to `destination` is refused before
    /// it leaves: one datagram from a socket bound to the link, the send
    /// answered `EPERM`, as the firewall's drop in `output` answers it.
    SentRefused {
        /// The link it is sent by, whatever the routes say.
        link: String,
        /// The address it is sent to.
        destination: std::net::Ipv4Addr,
    },
    /// The build produced this artefact.
    ///
    /// Checked offline against what the build wrote, not inside the image:
    /// the running system cannot see which files came out of the build that
    /// made it.
    ArtefactExists {
        /// The artefact, as the build's record names its format: `uki`.
        kind: String,
    },
    /// The machine's own idea of local time is this zone's.
    ///
    /// Asked of the C library rather than of a daemon: `timedatectl` answers
    /// over D-Bus, which this project does not install, and the answer would be
    /// what `systemd-timedated` was told rather than what every program on the
    /// machine actually reads. The daemon answers this by asking for the time
    /// twice — once as the machine sees it, once with the zone named — and
    /// comparing, which is correct in every season and needs no table of zone
    /// abbreviations.
    TimeZoneIs {
        /// The zone, as `tzdata` names it: `Europe/Berlin`.
        zone: String,
    },

    /// The keymap the console has actually loaded is this layout's.
    ///
    /// Asked of the console rather than of whatever set it: the answer is the
    /// map the kernel is holding, and the question is whether it matches what
    /// the named layout compiles to. So it stays true whichever service
    /// applied it, and false when nothing did — which is the state this image
    /// was in until somebody looked.
    ConsoleKeymapIs {
        /// The layout, as the configuration writes it: `de`.
        layout: String,
    },

    /// The machine runs with the ID `atomos-init` kept on the ESP it booted
    /// from (Q-149).
    ///
    /// Asked of what `atomos-init` said, read back from the kernel's log,
    /// against the ID systemd runs with: the file under `/etc` alone would say
    /// the same whether the ID came from the ESP or was made for this boot.
    MachineIdKept,

    /// The IOMMU translates what every PCI device of the machine reads and
    /// writes, strictly (REQ-PERIPHERAL-101): the kernel registered an
    /// IOMMU (`/sys/class/iommu`), every device is in a group, and no
    /// group's domain lets a device reach memory untranslated (`identity`)
    /// or keeps a mapping taken back until a batch (`DMA-FQ`). Whether a
    /// Thunderbolt domain's firmware protects memory before the kernel
    /// (`iommu_dma_protection`) is no part of it: that is the firmware's,
    /// a finding of the machine's posture (REQ-PERIPHERAL-103).
    ///
    /// Asked of what the kernel made of its devices, never of the words on
    /// its line: Intel's integrated GPU is untranslated under
    /// `iommu.passthrough=0` alone. A virtual machine without an IOMMU holds
    /// it, named by its signs ([`atomos_hardware::hypervisor`]): what its
    /// devices reach is its host's to contain.
    DevicesTranslated,

    /// Every socket and bus name of the running machine has an owner by
    /// the inventory's rules (roadmap M3.170): the
    /// unit whose control group made it or whose processes hold it, the
    /// socket unit that listens there, the test harness, a closed
    /// connection, or -- a UDP socket the kernel holds at one of these
    /// ports -- the tunnel declared there.
    SocketsAttributed {
        /// Each `WireGuard` access and link the configuration declares:
        /// `wireguard/<network>` or `links/<name>`, and its UDP port.
        tunnels: Vec<(String, u16)>,
    },

    /// Every TCP listener of the running machine outside the test harness
    /// that listens on an address of a network it serves is at a port
    /// declared on a network it listens on (roadmap M3.170).
    ListenersDeclared {
        /// Each network the machine is on, by its name, what the machine is
        /// on it -- those it provides are the ones it serves -- and the TCP
        /// ports `openings` opens on it.
        networks: Vec<(String, crate::schema::networks::Role, Vec<u16>)>,
    },

    /// The kernel mounts UDF, read-only (Q-636): a disc image laid out as
    /// Windows' installation media are -- UDF 1.02 behind an ISO 9660
    /// bridge, its partition read-only, a file past 4 GiB -- written by the
    /// daemon and mounted through a loop device, refused read and written
    /// and mounted read-only as `udf`, each of its files read back, nothing
    /// left mounted.
    UdfMountedReadOnly {
        /// Where the daemon writes the disc and mounts it: a directory
        /// in memory the machine has.
        directory: String,
    },

    /// Every frame and flow the machine sent on its wires is an encrypted
    /// or authenticated protocol, a row of the link's own protocols or of
    /// §12's exemptions, or what the configuration declares
    /// ([`traffic::findings`]; round 14's security scan).
    ///
    /// Verifies: STD-SEC-59
    /// Class: P.
    ///
    /// Asked by the run that captured every frame of the machine's cards, of
    /// the capture, once every round is over: neither daemon sees the wires.
    WiresEncrypted(traffic::Declared),

    /// No file under this directory matches the shape of private key
    /// material, but under the trees `own` names.
    NoPrivateKeyMaterial {
        /// Absolute path inside the image to search.
        root: String,
        /// Absolute paths, each passed over with everything under it: what
        /// a service keeps the machine's own keys in, made or laid down at
        /// its start on a pool and never in the image -- a cluster member's
        /// k3s's data (decision 0148).
        own: Vec<String>,
    },

    /// A claim about something the configuration says and nothing builds
    /// yet: asked like any other, and where it does not hold, said to be not
    /// built -- with why -- rather than failed. A person testing an image
    /// cannot be asked to know what is missing, and a claim that only ever
    /// fails for a known reason hides the one that fails for another.
    Unbuilt {
        /// What is not built, and where it is decided.
        why: String,
        /// The claim itself.
        claim: Box<Check>,
    },

    /// What this start wrote beside the image lies where the state model
    /// says a start writes: every path the root's writable layer held when
    /// the test's daemon started in this boot, before it asked anything --
    /// a file, a link, a
    /// directory with nothing in it, a removal -- below `/var`
    /// ([`crate::state::WRITTEN`]), at or below one of `declared`
    /// ([`crate::state::BESIDE_VAR`]), or one of a test image's own parts.
    ///
    /// Verifies: STD-STRUCT-27
    /// Class: P.
    WritesDeclared {
        /// Absolute paths, each declared with everything below it.
        declared: Vec<String>,
    },

    /// No regular file under this directory but the excused ones: nothing
    /// keeps a log of its own beside the journal.
    NoLogFiles {
        /// Absolute path inside the image to search.
        root: String,
        /// Absolute paths, each excused with everything under it.
        excused: Vec<String>,
    },

    /// The application a file of this media type opens in, on the machine,
    /// is this desktop entry, as GIO resolves it for `GtkUriLauncher`:
    /// the `mimeapps.list` files in their precedence, then the entries that
    /// declare the type, each of them only where its program is there.
    DefaultApplication {
        /// The media type, `text/html`.
        media_type: String,
        /// The desktop entry's ID, `chromium.desktop`; none where the
        /// project lays a list of its own, whose default -- any application
        /// installed on the machine -- the type is to open in (Q-528).
        entry: Option<String>,
    },

    /// A page of the atomos Manual in HTML is on the machine, whole: the
    /// page, every file of the machine's it loads or links to, and the
    /// search index it names -- what a browser needs to show it, and to
    /// search the manual from it, with no network.
    ManualPage {
        /// Absolute path inside the image.
        path: String,
    },

    /// The machine's fonts beneath a directory, as the PDF engine reads
    /// them for a font a document does not embed (`atomos-pdf-font`'s
    /// `SystemFonts`, decision 0254 section 5), give a face for every
    /// script the engine draws, and each Han script a face of its own
    /// region.
    FontScripts {
        /// The directory, `/usr/share/fonts`.
        directory: String,
    },
    /// The messages of a catalogue are, for a locale, the translations
    /// its upstream release gives them, as the C library looks each up:
    /// the directories [`atomos_gettext::lookup_order`] names for the
    /// locale under `/usr/share/locale`, the first catalogue of the domain
    /// that holds the message answering it (roadmap M12.36).
    Translated {
        /// The gettext domain: `gtk40`.
        domain: String,
        /// The upstream release whose translations are expected:
        /// `GTK 4.18.6`.
        release: String,
        /// The locale, as the configuration names it: `de_DE.UTF-8`.
        locale: String,
        /// The messages, each with its translation's digest.
        messages: Vec<Translated>,
    },
}

/// One lookup a [`Check::Routed`] asks of the kernel, and what must answer
/// it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteAsked {
    /// The address the packet is for.
    pub destination: std::net::IpAddr,
    /// For a packet forwarded from a client: the link it arrives on, by
    /// name, and its source; none for one the machine sends itself.
    pub arriving: Option<(String, std::net::IpAddr)>,
    /// The firewall's mark it carries, which a rule asks by.
    pub mark: Option<u32>,
    /// The link it must leave by.
    pub leaves: String,
    /// The router it must go through, where it must go through one.
    pub via: Option<std::net::IpAddr>,
    /// The table of the route that must answer, where the claim says which,
    /// and its metric, where the claim says that too: a tunnel's route has
    /// the metric its writer gives it, which the claim leaves to it.
    pub found: Option<(u32, Option<u32>)>,
}

/// A message a [`Check::Translated`] asks, and the translation expected of
/// it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Translated {
    /// Its context (`msgctxt`), where it has one.
    pub context: Option<String>,
    /// The message (`msgid`).
    pub identifier: String,
    /// The SHA-256 of the translation its release gives it, in
    /// hexadecimal.
    pub sha256: String,
}

/// A TLS server, asked from a network as a client meets it: what
/// [`Check::TlsAudited`] asks of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsFrom {
    /// The logical network to ask from.
    pub network: String,
    /// The network whose address of this machine is asked.
    pub on: String,
    /// The name its certificate is to be for, which the client names.
    pub name: String,
    /// The port it is asked on.
    pub port: u16,
    /// What it speaks once the handshake is made.
    pub speaks: Speaks,
    /// Whether the project declares an exception for the name
    /// (`cryptographic_exceptions`, `served:`), which lets a client of a
    /// classical key agreement in (D-20261227-2253-12): the server reads it
    /// from its machine's file, and the auditor, on a machine of its own, is
    /// told it here.
    pub excepted: bool,
}

/// What a TLS server speaks once its handshake is made, which decides how a
/// client meets it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Speaks {
    /// The keys of a clock: the NTS key exchange of `atomos-time serve`
    /// (RFC 8915), met by its handshake alone -- ALPN `ntske/1`, without
    /// which it answers no client -- its key agreed as every TLS server's of
    /// the machine's, in the hybrid where the client offers it (decision
    /// 0066).
    Nts,
}

impl Speaks {
    /// How the wire writes it: `nts`.
    #[must_use]
    pub fn written(self) -> &'static str {
        match self {
            Self::Nts => "nts",
        }
    }
}

/// The network whose Kea [`Check::DhcpRestarted`] keeps trying its sockets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Beside {
    /// The network, and its interface.
    pub network: String,
    /// The machine's own address there, whose DHCP port the daemon holds.
    pub address: String,
    /// The script, run by `sh -c` as root, that stops its Kea.
    pub stopping: String,
    /// The script that starts it again.
    pub starting: String,
}

/// How the frames of a DHCP starvation are sent ([`Check::DhcpFloodWithstood`]):
/// each asks for a made-up hardware address (`chaddr`), and the manner says
/// what the frame around it carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Flood {
    /// From the made-up address itself, as a crowd of new clients sends.
    MadeUp,
    /// From the hardware address of a client that holds a lease, borrowed:
    /// the source is a known client's, the address asked for is not.
    SpoofedSource,
    /// On a VLAN's wire with a priority tag within the VLAN's own -- a tag
    /// within a tag, which the VLAN's interface strips once more and hands
    /// its packet taps as its own.
    DoubleTagged,
}

impl Flood {
    /// How the wire writes it: `made-up`, `spoofed-source` or
    /// `double-tagged`.
    #[must_use]
    pub fn written(self) -> &'static str {
        match self {
            Self::MadeUp => "made-up",
            Self::SpoofedSource => "spoofed-source",
            Self::DoubleTagged => "double-tagged",
        }
    }
}

/// A discovery protocol the reflector passes between networks
/// ([`Check::Reflected`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Discovery {
    /// Multicast DNS with DNS-SD (RFC 6762, RFC 6763).
    Mdns,
    /// SSDP (`UPnP` Device Architecture 2.0, section 1).
    Ssdp,
}

impl Discovery {
    /// How the wire writes it: `mdns` or `ssdp`, as the reflector's
    /// instances are named.
    #[must_use]
    pub fn written(self) -> &'static str {
        match self {
            Self::Mdns => "mdns",
            Self::Ssdp => "ssdp",
        }
    }
}

/// A service a device announces in a [`Check::Reflected`]: at `port`, and
/// at `host` -- a machine of the project's -- or, where `None`, at the
/// announcing device's own address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Announced {
    /// The port it is announced at; by SSDP a TCP port, its `LOCATION`'s.
    pub port: Port,
    /// The address it is announced at, where it is not the announcer's
    /// own.
    pub host: Option<String>,
}

impl Announced {
    /// How the wire writes it: the port, `tcp/631`, and where it names a
    /// host, `@` and the address after it: `tcp/22@10.0.1.20`.
    #[must_use]
    pub fn written(&self) -> String {
        match &self.host {
            Some(host) => format!("{}@{host}", self.port.written()),
            None => self.port.written(),
        }
    }
}

/// A name, asked from a network of this machine's resolver as a client
/// asks: what [`Check::Resolves`] asks of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NameFrom {
    /// The network it is asked from.
    pub network: String,
    /// The network whose address of this machine is asked.
    pub on: String,
    /// The name.
    pub name: String,
    /// An address it is to be answered with, among any others.
    pub address: Option<String>,
    /// Whether the answer is to be authenticated.
    pub dnssec: bool,
    /// Whether it is to resolve: answered with an address, or `address`
    /// among them -- else answered with no address, or not `address`.
    pub answered: bool,
}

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

/// A site, asked from a network on its port as a client asks: what
/// [`Check::Certified`] asks of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertFrom {
    /// The network it is asked from.
    pub network: String,
    /// The network whose address of this machine is asked.
    pub on: String,
    /// The name the certificate is to be for.
    pub name: String,
    /// The port it is asked on.
    pub port: u16,
    /// How long the certificate is to stay valid at least, in seconds, from
    /// the moment it is asked: its horizon, where the test names one.
    pub valid_for: Option<u64>,
    /// Whether the certificate is to be trusted -- else served, and
    /// trusted by neither root.
    pub answered: bool,
}

/// A unit's lines in the journal since the machine started, as
/// `journalctl --unit` reads them: what [`Check::Logged`] asks of them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoggedBy {
    /// The unit.
    pub unit: String,
    /// A text the line holds.
    pub contains: Option<String>,
    /// The identifier of the message the line is an instance of: by its
    /// `MESSAGE_ID`, or, for a message of atomos's catalogue, by the name
    /// a program of atomos's wrote at the head of its text
    /// (`atomos_journal::identity`).
    pub message_id: Option<String>,
    /// The severity the line is at, or more severe.
    pub severity: Option<atomos_journal::Priority>,
    /// Whether such a line is to be there -- else none is.
    pub logged: bool,
}

/// What an act among a test's steps does (decision 0277 §3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    /// The unit restarted, as `systemctl restart` restarts it.
    Restart(String),
    /// One disturbance done to the machine, by its `--leave-out` word.
    Disturb(String),
    /// The machine or workload upgraded: atomos Migrations' rehearsal
    /// (decision 0277 §8, roadmap M3.158).
    Upgrade(String),
}

impl Check {
    /// That systemd holds `unit` active: the one way every claim of a
    /// running unit is asked. Its `ActiveState` whole, `ActiveState=active`,
    /// which no other state holds; `is-active` and the word "active" alone
    /// would pass on "inactive".
    #[must_use]
    pub fn unit_active(unit: &str) -> Self {
        Self::CommandOutputContains {
            argv: active_state(unit),
            needle: UNIT_ACTIVE.to_owned(),
        }
    }

    /// That systemd does not hold `unit` active -- stopped, failed, or never
    /// started: [`Check::unit_active`]'s answer, absent from what a
    /// `systemctl` that worked said.
    #[must_use]
    pub fn unit_not_active(unit: &str) -> Self {
        Self::CommandOutputExcludes {
            argv: active_state(unit),
            needle: UNIT_ACTIVE.to_owned(),
        }
    }

    /// The file a claim is about, when it is about one file's contents or
    /// shape rather than about what a program says.
    #[must_use]
    pub fn file(&self) -> Option<&str> {
        match self {
            Self::FileEquals { path, .. }
            | Self::FileContains { path, .. }
            | Self::PathIs { path, .. }
            | Self::SymlinkTargetEndsWith { path, .. }
            | Self::ManualPage { path } => Some(path),
            _ => None,
        }
    }
}

/// What a path has to be for a [`Check::PathIs`] to hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathKind {
    /// Anything at all: a file, a directory, a link.
    Anything,
    /// A regular file.
    File,
    /// A directory.
    Directory,
}

impl PathKind {
    /// The word the claim is written with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Anything => "anything",
            Self::File => "file",
            Self::Directory => "directory",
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

/// A breaker of a name the resolver answers a client on `network` (Q-230):
/// the running Unbound told, through its control socket, what `network`'s
/// view answers of `name` -- that it is nowhere, or, given `address`, that
/// it is at that address alone -- by a zone of the name's own in that
/// view; and the zone taken away again, with whatever it was given, which
/// leaves the view as it was written.
///
/// The view is what a client on the network is answered from first
/// (`view-first`, `atomos_modules::unbound::serve`). It holds the records
/// of the names the network is told -- the machine's own, its pair's, its
/// neighbours' -- in the one zone its records make, `.`, transparent, so
/// that a zone of the server's alone is never asked for them from there;
/// a name it holds no record of falls through to the server's zones. A
/// zone of the name's own is the closest to the name in the view, whether
/// or not the view holds it, and so answers it either way, as it says.
/// Nothing is read again: the resolver answers throughout, so a client that
/// asks while the name is broken is told the name does not exist, or the
/// address, and is never left without an answer; and the service that
/// tells Unbound the leases' names, which tells the server alone, leaves the
/// view as the breaker made it. Told by the test daemon, over the
/// resolver's control socket by atomos's own client: no image carries
/// Debian's `unbound-control` (decision 0313).
fn told_the_view(network: &str, name: &str, address: Option<&str>) -> Breaker {
    // A name written whole, with its root's dot, is the same name.
    let name = name.strip_suffix('.').unwrap_or(name);
    let (view, zone) = (quoted(network), quoted(&format!("{name}.")));
    let testd = reading::TESTD;
    Breaker::Commands {
        breaks: match address {
            None => format!("{testd} view-local-zone {view} {zone} always_nxdomain"),
            Some(address) => format!(
                "{testd} view-local-zone {view} {zone} static && {testd} view-local-data {view} \
                 {zone} {}",
                quoted(address)
            ),
        },
        mends: format!("{testd} view-local-zone-remove {view} {zone}"),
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
            argv: vec![
                "systemctl".to_owned(),
                "show".to_owned(),
                "--property=LoadState".to_owned(),
                unit.to_owned(),
            ],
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
            argv: vec!["test".to_owned(), "!".to_owned(), "-e".to_owned(), path],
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
        argv: vec![
            "sh".to_owned(),
            "-c".to_owned(),
            format!(
                "test \"$({command}; echo .)\" = {}",
                quoted(&format!("{value}\n."))
            ),
        ],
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

/// What systemd says of a unit that is active, asked by [`active_state`].
const UNIT_ACTIVE: &str = "ActiveState=active";

/// systemd asked for `unit`'s state, as [`Check::unit_active`] asks it.
fn active_state(unit: &str) -> Vec<String> {
    ["systemctl", "show", "--property=ActiveState", unit]
        .map(str::to_owned)
        .to_vec()
}

/// Where a machine's clock or country is written, `value`: its own `system`
/// block -- `own` -- or, for a machine of a project, which takes both from
/// its site (round 15), the site's line in the project file, `site`.
fn system_or_site<T>(
    config: &Config,
    (own, site): (&str, &str),
    value: &atomos_yaml::Spanned<T>,
) -> Origin {
    if of_a_project(config) {
        Origin::in_the_project(site, Some(crate::schema::at(value)))
    } else {
        Origin::placed(own, value)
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
        origin: Origin::placed("target", &config.target),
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
                argv: ["sh", "-c", &greeting_versioned(&greeting)]
                    .map(str::to_owned)
                    .to_vec(),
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
    let name = Origin::placed("name", &config.name);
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
                argv: ["sh", "-c", STATED].map(str::to_owned).to_vec(),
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
                argv: vec!["hostnamectl".to_owned()],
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
            origin: Origin::placed("description", description),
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
        origin: Origin::placed("name", &config.name),
        check: Check::SymlinkTargetEndsWith {
            path: "/etc/os-release".to_owned(),
            suffix: "usr/lib/os-release".to_owned(),
        },
    });
    out
}

#[cfg(test)]
mod tests {
    use super::{Check, Location, Origin};

    #[test]
    fn a_unit_is_active_by_its_whole_state_and_by_no_other() {
        // Partition of the states systemd says a unit is in (systemd's
        // `ActiveState`, org.freedesktop.systemd1(5)): the claim holds on
        // `active` alone, its negative on every other.
        let Check::CommandOutputContains { argv, needle } = Check::unit_active("wiki.service")
        else {
            panic!("asked of what systemctl prints");
        };
        assert_eq!(
            argv,
            [
                "systemctl",
                "show",
                "--property=ActiveState",
                "wiki.service"
            ]
        );
        for state in [
            "active",
            "reloading",
            "inactive",
            "failed",
            "activating",
            "deactivating",
            "maintenance",
            "refreshing",
        ] {
            let said = format!("ActiveState={state}\n");
            assert_eq!(said.contains(&needle), state == "active", "{state}");
        }
        assert_eq!(
            Check::unit_not_active("wiki.service"),
            Check::CommandOutputExcludes { argv, needle }
        );
    }

    #[test]
    fn an_origin_is_said_by_its_field_and_its_place_or_as_a_default() {
        // Partition of origins -- written in the machine's file, in the
        // project's, defaulted, made by atomos, decided by two lines -- each
        // said as docs/boot/testd.md's "origin" specifies.
        let at = Location { line: 9, column: 9 };
        let own = Origin::at("domain", at);
        assert_eq!(own.to_string(), "domain:9:9");
        assert_eq!((own.line(), own.place()), (Some(9), Some(at)));
        let theirs = Origin::in_the_project("domain", Some(at));
        assert_eq!(theirs.to_string(), "atomos.project.yaml: domain:9:9");
        let defaulted = Origin::defaulted("domain");
        assert_eq!(defaulted.to_string(), "domain:-");
        assert_eq!((defaulted.line(), defaulted.place()), (None, None));
        assert_eq!(Origin::written("domain", None), defaulted);
        // A value atomos made, at no place: a default, never line nought.
        let made = atomos_yaml::Spanned::new(true, atomos_text_location::Location::UNKNOWN);
        assert_eq!(Origin::placed("domain", &made), defaulted);
        // Two declarations deciding one claim: both said, the first's place
        // the claim's.
        let read: atomos_yaml::Spanned<bool> = atomos_yaml::read("\n\n   true\n").expect("a value");
        let both = own.clone().and("files.replaces_atomos", &read);
        assert_eq!(both.to_string(), "domain:9:9, files.replaces_atomos:3:4");
        assert_eq!(both.place(), Some(at));
        // Beside a default, or at no place, there is no second line to name.
        assert_eq!(
            Origin::defaulted("domain").and("files.replaces_atomos", &read),
            defaulted
        );
        assert_eq!(own.clone().and("files.replaces_atomos", &made), own);
        assert_eq!(
            both.also(),
            [(
                "files.replaces_atomos".to_owned(),
                Location { line: 3, column: 4 }
            )]
        );
    }

    #[test]
    fn an_origin_is_read_back_from_what_it_says_and_nothing_else_is_one() {
        // The one reader of the one form: each origin of the partition above
        // read back as it was, and each text no origin says refused -- a
        // line without its column, a line or column nought or with a leading
        // nought or a sign, in either declaration, an empty field or one with
        // a colon, a default with the project's file or a second
        // declaration, a declaration after a comma without its place.
        let at = Location { line: 9, column: 9 };
        let read: atomos_yaml::Spanned<bool> = atomos_yaml::read("\n\n   true\n").expect("a value");
        for origin in [
            Origin::at("domain", at),
            Origin::in_the_project("domain", Some(at)),
            Origin::defaulted("(always)"),
            Origin::at("files.from", at).and("files.replaces_atomos", &read),
            Origin::in_the_project("tests.unit", Some(at)).and("tests.holds", &read),
        ] {
            assert_eq!(origin.to_string().parse::<Origin>(), Ok(origin.clone()));
        }
        for unsaid in [
            "",
            "hostname",
            "hostname:4",
            "hostname:0:3",
            "hostname:4:0",
            "hostname:04:11",
            "hostname:4:011",
            "hostname:+4:11",
            "hostname:4:x",
            ":4:5",
            "a:b:4:5",
            "atomos.project.yaml: domain:-",
            "domain:-, files.from:6:11",
            "domain:9:9, files.from:-",
            "domain:9:9, files.from:6",
            "domain:9:9, files.from:0:3",
            "domain:9:9, files.from:6:0",
            "domain:9:9,files.from:6:11",
        ] {
            assert_eq!(unsaid.parse::<Origin>(), Err(super::Unsaid), "{unsaid:?}");
        }
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        #[test]
        fn every_origin_said_is_read_back_as_it_was(
            field in "[a-z_]{1,8}(\\.[a-z_]{1,8}){0,3}|[a-z_.:, -]{0,6}",
            at in proptest::option::of((0_u64..100_000, 0_u64..500)),
            in_project in proptest::bool::ANY,
            also in proptest::collection::vec(
                ("[a-z_]{1,8}|[a-z_.:, -]{0,4}", 0_u64..1000, 0_u64..500),
                0..3,
            ),
        ) {
            // Property: whatever the constructors make -- at line or column
            // nought, a default, or a second declaration beside either --
            // its saying reads back to it, where each field it names is a
            // path as the schema writes one, and is refused where one is
            // not, never read as another origin.
            let place = at.map(|(line, column)| Location { line, column });
            let mut origin = if in_project {
                Origin::in_the_project(&field, place)
            } else {
                Origin::written(&field, place)
            };
            for (other, line, column) in also {
                let value =
                    atomos_yaml::Spanned::new((), atomos_text_location::Location::new(line, column, 0));
                origin = origin.and(&other, &value);
            }
            let said = origin.to_string();
            let read = said.parse::<Origin>();
            let named = super::named(origin.field()).is_ok()
                && origin.also().iter().all(|(other, _)| super::named(other).is_ok());
            if named {
                proptest::prop_assert_eq!(read, Ok(origin), "{}", said);
            } else {
                proptest::prop_assert_eq!(read, Err(super::Unsaid), "{}", said);
            }
        }
    }
}
