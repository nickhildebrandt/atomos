// SPDX-License-Identifier: Apache-2.0

//! A program run as a native service of the operator's own (M3.22, Q-314):
//! a general building block, not a module per kind of application.
//!
//! ```yaml
//! services:
//!   - name: releases
//!     package: nginx                # optional: the Debian package that brings the program
//!     command: [/usr/sbin/nginx, -e, stderr, -c, /etc/releases/nginx.conf, -g, "daemon off;"]
//!     speaks: [http]
//!     reachable_from: [home]
//!     reads: [/srv/work/releases]
//! ```
//!
//! A service says what it speaks, never which port (Q-336): an application
//! protocol of atomos's catalogue ([`crate::protocols`]), whose standard
//! gives its ports and whose judgement says whether the internet has any
//! business reaching it. A port is written only where the software listens
//! elsewhere, `postgresql/15432`; software the catalogue does not describe
//! is written by its transport and port, `tcp/7777`.
//!
//! A service the internet reaches may be narrowed to the countries its
//! senders are in, `countries: [DE, AT, CH]` (decision 0092): an additional
//! factor against the internet's noise, never the protection itself -- a
//! sender abroad behind a VPN at home is let through, and a sender at home
//! whom DB-IP places abroad is not.
//!
//! What a service *is* is said here: its program, where the program comes
//! from, the protocols it answers in and the networks that reach them, what it
//! reads beyond the system's own files, the secrets it is handed and what its
//! program makes outside its state directory. How it is confined is not: the
//! unit is written by the unit module, under the baseline every unit of
//! atomos's carries, and no directive of it is named here (§12, §5b). What a
//! service is granted beyond it is a closed set -- capabilities, address
//! families, the tunnel's device, root last -- each a held finding the
//! configuration acknowledges with its reason (the owner's F2, 2026-12-22
//! 22:23: exactly the rights it needs, whoever wrote it). Its own
//! configuration file comes through `files`, as every file the operator ships
//! does.

use atomos_brake::kept::NAME;
use atomos_port::Port;
use atomos_program_manifest::{AddressFamily, Capability, Executes};
use atomos_yaml::Spanned;
use serde::Deserialize;

use super::devices::Device;
use super::observation::Metrics;
use super::removed::{Removed, ServicePorts};
use super::units::{ACCOUNT_NAME, Program, named};
use super::{Config, VaultRef, at, once, validate_absolute_path};
use crate::error::Error;
use crate::protocols::Spoken;
use crate::schema::registry::{Absence, Block, Described, Field, Kind, Shape, Shaped, Value, Word};

/// The first port nobody but root binds: a service that answers on one below
/// it is granted the one capability that binds it, and nothing else.
pub const PRIVILEGED: u16 = 1024;

/// What every unit atomos writes for itself begins with: no service the
/// operator names may, so that its unit and its directories are never one of
/// atomos's own.
pub const ATOMOS_OWN: &str = "atomos-";

/// The names a service may not have, as its `AppArmor` profile is laid
/// under `/etc/apparmor.d` by its name (roadmap M4.9): each directory the
/// parser reads there beside the profiles -- the ABI every profile names,
/// the abstractions, the tunables, the local additions, the profiles
/// disabled or in complain mode, the cache -- which a file of that name
/// would take, so that no profile's `abi <abi/4.0>` resolved and the
/// machine's whole policy failed to compile; and `unconfined`, the kernel's
/// own name for what no profile confines.
pub const APPARMOR_RESERVED: &[&str] = &[
    "abi",
    "abstractions",
    "cache",
    "disable",
    "force-complain",
    "local",
    "tunables",
    "unconfined",
];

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
#[derive(Debug, Clone, Deserialize)]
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

    /// The application protocols it answers in, `https`, each on the
    /// ports its standard gives it -- or the one written after it,
    /// `postgresql/15432` -- or, for software atomos's catalogue does not
    /// describe, a transport and port, `tcp/7777`: each port opened on
    /// every network `reachable_from` names and on no other. Absent, it
    /// answers on none.
    #[serde(default)]
    pub speaks: Vec<Spanned<Spoken>>,

    /// The port numbers it answered on before it said what it speaks:
    /// refused wherever it is written (Q-336).
    #[serde(default)]
    pub ports: Removed<ServicePorts>,

    /// The networks that reach what it speaks. Required with `speaks`, and
    /// refused without it.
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

    /// The endpoint it serves its own metrics at, where it serves any
    /// (decision 0278 section 1).
    #[serde(default)]
    pub metrics: Option<Spanned<Metrics>>,

    /// The dashboards people wrote for it, each a file of the project's
    /// repository, by its path from this file (decision 0278 section 7).
    #[serde(default)]
    pub dashboards: Vec<Spanned<String>>,

    /// The devices it opens, each a word of the one vocabulary it shares
    /// with the kiosk ([`super::devices`], Q-193): `gpio`, `serial`, ...
    /// -- but `tun`, whose tunnel no service could make. Absent, none: a
    /// `/dev` of its own, with the pseudo devices alone.
    #[serde(default)]
    pub devices: Vec<Spanned<Device>>,

    /// The other services of the project's it requires, by their names: it
    /// is started after each of them, is not started where one of them
    /// fails to start, and is stopped or restarted with one that is on
    /// purpose (`Requires=`, `After=`). Absent, none.
    #[serde(default)]
    pub requires: Vec<Spanned<String>>,

    /// The secrets it is handed as it starts, each by the name its program
    /// reads it under and the vault's entry it is (Q-128, decision 0033):
    /// read from the vault by the keyring, into its own credentials
    /// directory in memory (`LoadCredential=`, `$CREDENTIALS_DIRECTORY`),
    /// never into the image, its environment or its command. Absent, none.
    #[serde(default)]
    pub credentials: Vec<Spanned<Credential>>,

    /// What its program makes at its first start outside its state
    /// directory, at a path it insists on (the foreign-software report's
    /// D-26): each a file or a directory, left out of the image, which
    /// lays a link there to its place in the service's state directory --
    /// kept as the rest of what it keeps is, under the one state model
    /// (decision 0094). Absent, none.
    #[serde(default)]
    pub state: Vec<Spanned<Kept>>,

    /// The capabilities it is granted beyond the baseline, each by the
    /// kernel's name (capabilities(7)), `CAP_NET_ADMIN`: a held finding
    /// each (`service-granted`, the owner's F2). Absent, none -- but the
    /// one that binds a port below 1024, which what it speaks derives.
    #[serde(default)]
    pub capabilities: Vec<Spanned<GrantedCapability>>,

    /// The address families it opens beside the network's, local sockets,
    /// IPv4 and IPv6, each by the kernel's name, `AF_NETLINK`: a held
    /// finding each (`service-granted`). Absent, none.
    #[serde(default)]
    pub families: Vec<Spanned<GrantedFamily>>,

    /// Whether it runs as root, written only as `true`: full root, as a
    /// process of root's that reaches systemd's socket administers the
    /// machine, with no capability beyond those it is granted and the
    /// rest of the baseline kept -- the held finding `service-as-root`,
    /// critical, acknowledged only where no narrower grant does (the
    /// owner's F2). Absent, an account of its own.
    #[serde(default)]
    pub root: Option<Spanned<bool>>,
}

/// A secret a service is handed as it starts ([`Service::credentials`]).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Credential {
    /// The name its program reads it under, in its credentials directory:
    /// a file name of letters, digits, `-`, `_` and `.`.
    pub name: Spanned<String>,
    /// The vault's entry it is, `vault:<entry>`.
    pub secret: Spanned<VaultRef>,
}

/// A path a service's program makes at its first start outside its state
/// directory ([`Service::state`]): the kind is the key (S-SHAPE-3).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Kept {
    /// A file it makes there: the directory it lies in is made in the
    /// state directory, and the program makes the file through the link.
    #[serde(default)]
    pub file: Option<Spanned<String>>,
    /// A directory it makes there: made in the state directory, which the
    /// program finds through the link.
    #[serde(default)]
    pub directory: Option<Spanned<String>>,
}

/// A path kept as [`Kept`] says, once it is checked: which kind, and where.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeptAt<'a> {
    /// A file at the path.
    File(&'a str),
    /// A directory at the path.
    Directory(&'a str),
}

impl KeptAt<'_> {
    /// The path the program insists on.
    #[must_use]
    pub fn path(self) -> String {
        match self {
            Self::File(path) | Self::Directory(path) => path.to_owned(),
        }
    }

    /// Where it is kept in the state directory of the service `name`: the
    /// same path below it, `/etc/tunnel/node.key` at
    /// `/var/lib/<name>/etc/tunnel/node.key`, so that no two paths are kept
    /// at one place.
    #[must_use]
    pub fn kept_in(self, name: &str) -> String {
        format!("{}{}", state_of(name), self.path())
    }

    /// The directory the state directory holds for it, relative to
    /// `/var/lib` as `StateDirectory=` names one: a file's directory, or the
    /// directory itself.
    #[must_use]
    pub fn directory(self, name: &str) -> String {
        let made = match self {
            Self::File(path) => path.rsplit_once('/').map_or("", |(directory, _)| directory),
            Self::Directory(path) => path,
        };
        format!("{name}{made}")
    }
}

impl Kept {
    /// The path and its kind, where exactly one is written -- which the
    /// check step holds every entry to.
    #[must_use]
    pub fn at(&self) -> Option<KeptAt<'_>> {
        match (&self.file, &self.directory) {
            (Some(file), None) => Some(KeptAt::File(&file.value)),
            (None, Some(directory)) => Some(KeptAt::Directory(&directory.value)),
            _ => None,
        }
    }

    /// The path, as written, of whichever kind is written.
    fn written(&self) -> Option<&Spanned<String>> {
        self.file.as_ref().or(self.directory.as_ref())
    }
}

/// The services' part of the keyring's table: which unit is given which
/// entry of the vault, under which name (Q-128, decision 0033) -- the one
/// path the module writes it at and the claims read it from.
#[must_use]
pub fn credential_table() -> String {
    format!("{}/services", atomos_vault::CREDENTIAL_TABLES)
}

/// The trees of the image a path a service's program makes may lie in
/// ([`Service::state`]), each in the directory of the service's own name
/// there: where the image lays its files and nothing on the machine writes,
/// so that a path the program insists on there is one only a link makes
/// writable. Anywhere else is a place the machine writes already, none of a
/// service's, or -- the rest of `/etc` and `/usr` -- one the image's own
/// programs read, as root among them: a link there would hand the service's
/// account what root acts on (`/etc/udev/rules.d`, `/usr/lib/tmpfiles.d`).
pub const KEPT_FROM: [&str; 3] = ["/etc", "/opt", "/usr/lib"];

/// The directories of `name` a path its program makes may lie in or be,
/// one in each tree of [`KEPT_FROM`].
#[must_use]
pub fn kept_from(name: &str) -> [String; 3] {
    KEPT_FROM.map(|tree| format!("{tree}/{name}"))
}

/// A capability a service of the project's may be granted, by the kernel's
/// name (capabilities(7)): the program manifest's closed list
/// ([`atomos_program_manifest::Capability`]), each one capability -- but
/// the one that binds a port below 1024, which what the service speaks
/// derives, and the pair that changes users, which is two.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
pub enum GrantedCapability {
    /// Configure interfaces, addresses, routes and tunnels.
    #[serde(rename = "CAP_NET_ADMIN")]
    NetAdmin,
    /// Open raw and packet sockets.
    #[serde(rename = "CAP_NET_RAW")]
    NetRaw,
    /// Change the owner of a file.
    #[serde(rename = "CAP_CHOWN")]
    Chown,
    /// Set the clock.
    #[serde(rename = "CAP_SYS_TIME")]
    SysTime,
    /// Read and write any file whatever its permissions say.
    #[serde(rename = "CAP_DAC_OVERRIDE")]
    DacOverride,
    /// Read any file and search any directory whatever its permissions say.
    #[serde(rename = "CAP_DAC_READ_SEARCH")]
    DacReadSearch,
    /// Signal a process of another user's.
    #[serde(rename = "CAP_KILL")]
    Kill,
    /// Write to the audit log.
    #[serde(rename = "CAP_AUDIT_WRITE")]
    AuditWrite,
    /// Administer the system: mounts, namespaces and much else.
    #[serde(rename = "CAP_SYS_ADMIN")]
    SysAdmin,
    /// Speak to a device's hardware in its own commands.
    #[serde(rename = "CAP_SYS_RAWIO")]
    SysRawio,
    /// Load BPF programs and make their maps.
    #[serde(rename = "CAP_BPF")]
    Bpf,
    /// Set any thread's scheduling.
    #[serde(rename = "CAP_SYS_NICE")]
    SysNice,
    /// Set a timer that wakes the machine.
    #[serde(rename = "CAP_WAKE_ALARM")]
    WakeAlarm,
}

impl GrantedCapability {
    /// Every one, in the order of the manifest's list.
    pub const ALL: [Self; 13] = [
        Self::NetAdmin,
        Self::NetRaw,
        Self::Chown,
        Self::SysTime,
        Self::DacOverride,
        Self::DacReadSearch,
        Self::Kill,
        Self::AuditWrite,
        Self::SysAdmin,
        Self::SysRawio,
        Self::Bpf,
        Self::SysNice,
        Self::WakeAlarm,
    ];

    /// The program manifest's capability it is: the one list a unit's walls
    /// are compiled from.
    #[must_use]
    pub const fn granted(self) -> Capability {
        match self {
            Self::NetAdmin => Capability::ManageNetwork,
            Self::NetRaw => Capability::RawSocket,
            Self::Chown => Capability::ChangeOwner,
            Self::SysTime => Capability::SetClock,
            Self::DacOverride => Capability::OverridePermissions,
            Self::DacReadSearch => Capability::ReadEverything,
            Self::Kill => Capability::SignalOthers,
            Self::AuditWrite => Capability::WriteAudit,
            Self::SysAdmin => Capability::Administer,
            Self::SysRawio => Capability::ReachHardware,
            Self::Bpf => Capability::LoadPrograms,
            Self::SysNice => Capability::RaisePriority,
            Self::WakeAlarm => Capability::WakeAlarm,
        }
    }

    /// Its name, as the kernel and the configuration write it.
    #[must_use]
    pub fn word(self) -> &'static str {
        self.granted().directive()
    }
}

/// An address family a service of the project's may be granted beside its
/// network's -- local sockets, IPv4 and IPv6 -- by the kernel's name: the
/// program manifest's closed list ([`AddressFamily`]) less those.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
pub enum GrantedFamily {
    /// The kernel's own sockets: addresses, routes and udev's announcements.
    #[serde(rename = "AF_NETLINK")]
    Netlink,
    /// An interface's frames.
    #[serde(rename = "AF_PACKET")]
    Packet,
    /// A PPP session over Ethernet.
    #[serde(rename = "AF_PPPOX")]
    Pppox,
    /// A Bluetooth controller and its protocols.
    #[serde(rename = "AF_BLUETOOTH")]
    Bluetooth,
    /// The kernel's ciphers, asked over a socket.
    #[serde(rename = "AF_ALG")]
    Alg,
}

impl GrantedFamily {
    /// Every one, in the kernel's order.
    pub const ALL: [Self; 5] = [
        Self::Netlink,
        Self::Packet,
        Self::Pppox,
        Self::Bluetooth,
        Self::Alg,
    ];

    /// The program manifest's family it is.
    #[must_use]
    pub const fn granted(self) -> AddressFamily {
        match self {
            Self::Netlink => AddressFamily::Netlink,
            Self::Packet => AddressFamily::Packet,
            Self::Pppox => AddressFamily::Pppox,
            Self::Bluetooth => AddressFamily::Bluetooth,
            Self::Alg => AddressFamily::Alg,
        }
    }

    /// Its name, as the kernel and the configuration write it.
    #[must_use]
    pub const fn word(self) -> &'static str {
        self.granted().word()
    }
}

/// One thing a service is granted beyond the baseline, which raises a held
/// finding of its own ([`Service::granted`]): a capability, an address
/// family or a device whose grant the baseline of a service leaves out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Grant {
    /// A capability.
    Capability(GrantedCapability),
    /// An address family.
    Family(GrantedFamily),
    /// A device of the one vocabulary (Q-193): every word, as F2 has atomos
    /// point out every grant -- `tun`, whose tunnel takes `CAP_NET_ADMIN`
    /// beside it, among them.
    Device(Device),
}

impl std::fmt::Display for Grant {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Capability(capability) => formatter.write_str(capability.word()),
            Self::Family(family) => formatter.write_str(family.word()),
            Self::Device(device) => write!(formatter, "device {device}"),
        }
    }
}

/// Where a service keeps what lasts beyond a stop, `/var/lib/<name>`: its
/// state directory, which a dataset named by it holds on a machine with a
/// pool (decision 0094).
#[must_use]
pub fn state_of(name: &str) -> String {
    format!("/var/lib/{name}")
}

impl Described for Service {
    const BLOCK: &'static Block = {
        let (
            name,
            package,
            command,
            speaks,
            ports,
            reachable_from,
            countries,
            reads,
            metrics,
            dashboards,
            devices,
            requires,
            credentials,
            state,
            capabilities,
            families,
            root,
        ) = match None::<&Self> {
            Some(Self {
                name,
                package,
                command,
                speaks,
                ports,
                reachable_from,
                countries,
                reads,
                metrics,
                dashboards,
                devices,
                requires,
                credentials,
                state,
                capabilities,
                families,
                root,
            }) => (
                Some(name),
                Some(package),
                Some(command),
                Some(speaks),
                Some(ports),
                Some(reachable_from),
                Some(countries),
                Some(reads),
                Some(metrics),
                Some(dashboards),
                Some(devices),
                Some(requires),
                Some(credentials),
                Some(state),
                Some(capabilities),
                Some(families),
                Some(root),
            ),
            None => (
                None, None, None, None, None, None, None, None, None, None, None, None, None, None,
                None, None, None,
            ),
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
                    Absence::Nothing("none: the program is one the image has already"),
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
                    speaks,
                    "speaks",
                    Kind::Opening,
                    Absence::Nothing("none: the service answers nobody"),
                    "The application protocols it answers in, `https`, each on the ports its \
                        standard gives it -- or the one written after it, `postgresql/15432` -- \
                        or, for software atomos's catalogue does not describe, a transport and \
                        port, `tcp/7777`: each port opened on every network `reachable_from` \
                        names and on no other. Absent, it answers on none.",
                ),
                Field::of(
                    ports,
                    "ports",
                    Kind::Removed,
                    Absence::Nothing(
                        "none: refused wherever it is written -- a service says what it speaks, \
                            never which port (Q-336, decision 0082)",
                    ),
                    "The port numbers it answered on before it said what it speaks: refused \
                        wherever it is written (Q-336).",
                ),
                Field::of(
                    reachable_from,
                    "reachable_from",
                    Kind::Opening,
                    Absence::Nothing(
                        "none: no network reaches it; refused missing beside `speaks`",
                    ),
                    "The networks that reach what it speaks. Required with `speaks`, and refused \
                        without it.",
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
                    Absence::Nothing("none: it reads the system's own files alone"),
                    "The paths it reads beyond the system's own files, each of which has to be \
                        there for it to start -- and is waited for, where a mount brings it. \
                        Read-only, as everything is to it.",
                ),
                Field::of(
                    metrics,
                    "metrics",
                    Kind::Part,
                    Absence::Nothing(
                        "none: its folder, dashboard and data sources are there all the same \
                            (decision 0278 section 1)",
                    ),
                    "The endpoint it serves its own metrics at, where it serves any (decision \
                        0278 section 1).",
                ),
                Field::of(
                    dashboards,
                    "dashboards",
                    Kind::Fact,
                    Absence::Nothing("none: the dashboard atomos makes for it alone"),
                    "The dashboards people wrote for it, each a file of the project's \
                        repository, by its path from this file (decision 0278 section 7).",
                ),
                Field::of(
                    devices,
                    "devices",
                    Kind::Opening,
                    Absence::Nothing("none: a `/dev` of its own, with the pseudo devices alone"),
                    "The devices it opens, each a word of the one vocabulary it shares with the \
                        kiosk and each pointed out as a held finding, `service-granted` (the \
                        owner's F2): low, high for `kvm` and `tun`.",
                ),
                Field::of(
                    requires,
                    "requires",
                    Kind::Fact,
                    Absence::Nothing(
                        "none: it is started on its own, after nothing of the project's",
                    ),
                    "The other services of the project's it requires, by their names: it is \
                        started after each of them, is not started where one of them fails to \
                        start, and is stopped or restarted with one that is on purpose \
                        (`Requires=`, `After=`).",
                ),
                Field::of(
                    credentials,
                    "credentials",
                    Kind::List,
                    Absence::Nothing("none: the service is handed no secret"),
                    "The secrets it is handed as it starts, each an entry of the project's vault \
                        read by the keyring into its own credentials directory in memory \
                        (`LoadCredential=`, `$CREDENTIALS_DIRECTORY`), never into the image, its \
                        environment or its command. Refused on a service granted root, which the \
                        keyring hands nothing.",
                ),
                Field::of(
                    state,
                    "state",
                    Kind::List,
                    Absence::Nothing("none: the program makes nothing outside its state directory"),
                    "What its program makes at its first start outside its state directory, at \
                        a path it insists on below `/etc/<name>`, `/opt/<name>` or \
                        `/usr/lib/<name>`: each a file or a directory, left out of the image, \
                        which lays a link there to its place in the state directory, kept as the \
                        rest of what the service keeps is (decision 0094).",
                ),
                Field::of(
                    capabilities,
                    "capabilities",
                    Kind::Opening,
                    Absence::Nothing(
                        "none: no capability beyond the baseline but the one that binds a port \
                            below 1024, which `speaks` derives",
                    ),
                    "The capabilities it is granted beyond the baseline, each by the kernel's \
                        name (capabilities(7)), `CAP_NET_ADMIN`: each pointed out as a held \
                        finding, `service-granted` (the owner's F2). `CAP_SYS_RAWIO` only beside \
                        the device it reaches.",
                ),
                Field::of(
                    families,
                    "families",
                    Kind::Opening,
                    Absence::Nothing("none: local sockets, IPv4 and IPv6, its network's"),
                    "The address families it opens beside its network's -- local sockets, IPv4 \
                        and IPv6 --, each by the kernel's name, `AF_NETLINK`: each pointed out as \
                        a held finding, `service-granted`.",
                ),
                Field::of(
                    root,
                    "root",
                    Kind::Opening,
                    Absence::Nothing("none: an account of its own"),
                    "That it runs as root, written only as `true`: full root, as a process of \
                        root's that reaches systemd's socket administers the machine, with no \
                        capability beyond those it is granted and the rest of the baseline kept \
                        -- the held finding `service-as-root`, critical, acknowledged only where \
                        no narrower grant does (the owner's F2). `false`, which says nothing, is \
                        turned away.",
                ),
            ],
        }
    };
}

impl Described for Credential {
    const BLOCK: &'static Block = {
        let (name, secret) = match None::<&Self> {
            Some(Self { name, secret }) => (Some(name), Some(secret)),
            None => (None, None),
        };
        &Block {
            name: "Credential",
            help: "A secret a service is handed as it starts.",
            closed: true,
            fields: &[
                Field::of(
                    name,
                    "name",
                    Kind::Identity,
                    Absence::Refused("the name its program reads the credential under"),
                    "The name its program reads it under, in its credentials directory: a file \
                        name of letters, digits, `-`, `_` and `.`, each once.",
                ),
                Field::of(
                    secret,
                    "secret",
                    Kind::Fact,
                    Absence::Refused("the vault's entry the credential is, `vault:<entry>`"),
                    "The vault's entry it is, `vault:<entry>`: whether the vault holds it is \
                        checked with the configuration's other references.",
                ),
            ],
        }
    };
}

impl Described for Kept {
    const BLOCK: &'static Block = {
        let (file, directory) = match None::<&Self> {
            Some(Self { file, directory }) => (Some(file), Some(directory)),
            None => (None, None),
        };
        &Block {
            name: "Kept",
            help: "A path a service's program makes at its first start outside its state \
                directory: the kind is the key.",
            closed: true,
            fields: &[
                Field::of(
                    file,
                    "file",
                    Kind::Fact,
                    Absence::Nothing("none; one of `file` and `directory` is written"),
                    "A file it makes there, by its absolute path: the directory it lies in is \
                        made in the state directory, and the program makes the file through the \
                        link.",
                ),
                Field::of(
                    directory,
                    "directory",
                    Kind::Fact,
                    Absence::Nothing("none; one of `file` and `directory` is written"),
                    "A directory it makes there, by its absolute path: made in the state \
                        directory, which the program finds through the link.",
                ),
            ],
        }
    };
}

/// A capability is one word of the manifest's closed list, by the kernel's
/// name.
impl Shaped for GrantedCapability {
    const SHAPE: Shape = {
        let (Some(
            Self::NetAdmin
            | Self::NetRaw
            | Self::Chown
            | Self::SysTime
            | Self::DacOverride
            | Self::DacReadSearch
            | Self::Kill
            | Self::AuditWrite
            | Self::SysAdmin
            | Self::SysRawio
            | Self::Bpf
            | Self::SysNice
            | Self::WakeAlarm,
        )
        | None) = None::<Self>;
        Shape::Value(Value::Word(&[
            Word {
                word: "CAP_NET_ADMIN",
                help: "Configure interfaces, addresses, routes and tunnels.",
            },
            Word {
                word: "CAP_NET_RAW",
                help: "Open raw and packet sockets.",
            },
            Word {
                word: "CAP_CHOWN",
                help: "Change the owner of a file.",
            },
            Word {
                word: "CAP_SYS_TIME",
                help: "Set the clock.",
            },
            Word {
                word: "CAP_DAC_OVERRIDE",
                help: "Read and write any file whatever its permissions say.",
            },
            Word {
                word: "CAP_DAC_READ_SEARCH",
                help: "Read any file and search any directory whatever its permissions say.",
            },
            Word {
                word: "CAP_KILL",
                help: "Signal a process of another user's.",
            },
            Word {
                word: "CAP_AUDIT_WRITE",
                help: "Write to the audit log.",
            },
            Word {
                word: "CAP_SYS_ADMIN",
                help: "Administer the system: mounts, namespaces and much else.",
            },
            Word {
                word: "CAP_SYS_RAWIO",
                help: "Speak to a device's hardware in its own commands, beside the device it \
                    reaches.",
            },
            Word {
                word: "CAP_BPF",
                help: "Load BPF programs and make their maps.",
            },
            Word {
                word: "CAP_SYS_NICE",
                help: "Set any thread's scheduling.",
            },
            Word {
                word: "CAP_WAKE_ALARM",
                help: "Set a timer that wakes the machine.",
            },
        ]))
    };
}

/// An address family is one word of the manifest's closed list, by the
/// kernel's name.
impl Shaped for GrantedFamily {
    const SHAPE: Shape = {
        let (Some(Self::Netlink | Self::Packet | Self::Pppox | Self::Bluetooth | Self::Alg) | None) =
            None::<Self>;
        Shape::Value(Value::Word(&[
            Word {
                word: "AF_NETLINK",
                help: "The kernel's own sockets: addresses, routes and udev's announcements.",
            },
            Word {
                word: "AF_PACKET",
                help: "An interface's frames.",
            },
            Word {
                word: "AF_PPPOX",
                help: "A PPP session over Ethernet.",
            },
            Word {
                word: "AF_BLUETOOTH",
                help: "A Bluetooth controller and its protocols.",
            },
            Word {
                word: "AF_ALG",
                help: "The kernel's ciphers, asked over a socket.",
            },
        ]))
    };
}

impl Service {
    /// Its unit's name, `<name>.service`.
    #[must_use]
    pub fn unit(&self) -> String {
        format!("{}.service", self.name.value)
    }

    /// Its ports, each with the entry of `speaks` it follows from.
    pub fn ports(&self) -> impl Iterator<Item = (Port, &Spanned<Spoken>)> {
        self.speaks.iter().flat_map(|spoken| {
            spoken
                .value
                .ports()
                .into_iter()
                .map(move |port| (port, spoken))
        })
    }

    /// Whether it answers on a port below [`PRIVILEGED`], and so is granted
    /// the capability that binds one.
    #[must_use]
    pub fn binds_privileged(&self) -> bool {
        self.ports().any(|(port, _)| port.number.get() < PRIVILEGED)
    }

    /// Whether it runs as root ([`Service::root`]).
    #[must_use]
    pub fn as_root(&self) -> bool {
        self.root.as_ref().is_some_and(|root| root.value)
    }

    /// What it is granted beyond the baseline, each where it is written:
    /// its capabilities, its address families and its devices -- each a
    /// held finding of its own (`service-granted`, the owner's F2, which
    /// goes before Q-193's devices granted without one: the coordinator's
    /// ruling of 2026-12-29 11:15).
    #[must_use]
    pub fn granted(&self) -> Vec<(Grant, crate::error::Location, &'static str)> {
        let capabilities = self.capabilities.iter().map(|capability| {
            (
                Grant::Capability(capability.value),
                at(capability),
                "services.capabilities",
            )
        });
        let families = self
            .families
            .iter()
            .map(|family| (Grant::Family(family.value), at(family), "services.families"));
        let devices = self
            .devices
            .iter()
            .map(|word| (Grant::Device(word.value), at(word), "services.devices"));
        capabilities.chain(families).chain(devices).collect()
    }

    /// The paths its program makes outside its state directory, each with
    /// its kind ([`Service::state`]).
    pub fn kept(&self) -> impl Iterator<Item = KeptAt<'_>> {
        self.state.iter().filter_map(|kept| kept.value.at())
    }
}

/// Check every service on its own terms. Whether its networks are declared,
/// whether its ports are another's, whether its package is listed twice, is
/// coherence.
///
/// # Errors
///
/// The first [`Error::Invalid`] found.
pub(super) fn validate(path: &str, config: &Config) -> Result<(), Error> {
    let services = &config.services;
    for (index, service) in services.iter().enumerate() {
        named(
            path,
            "services.name",
            &service.name,
            ACCOUNT_NAME,
            "names the service's unit, <name>.service, the account it runs as, and its \
             directories under /run and /var/lib",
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
        if APPARMOR_RESERVED.contains(&service.name.value.as_str()) {
            return Err(invalid(
                path,
                &service.name,
                "services.name",
                "a name AppArmor keeps for itself",
                "a name AppArmor does not keep",
                "the service's AppArmor profile is laid under /etc/apparmor.d by its name, where \
                 the parser keeps a directory of this name, or the kernel a profile; name the \
                 service for what it is",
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
        speaks(path, service)?;
        countries(path, service)?;
        reads(path, service)?;
        super::observation::validate(
            path,
            "services",
            service.metrics.as_ref(),
            &service.dashboards,
        )?;
        its_directory_is_no_system_s(path, config, service)?;
        once(path, &service.devices, "services.devices", "device")?;
        requires(path, service)?;
        its_program_is_the_image_s(path, service)?;
        credentials(path, service)?;
        state(path, service)?;
        once(
            path,
            &service.capabilities,
            "services.capabilities",
            "capability",
        )?;
        once(path, &service.families, "services.families", "family")?;
        raw_hardware_beside_its_device(path, service)?;
        if let Some(root) = service.root.as_ref().filter(|root| !root.value) {
            return Err(crate::error::Invalid {
                path: path.to_owned(),
                location: at(root),
                field: "services.root".to_owned(),
                problem: "root written as false".to_owned(),
                expected: "root: true, or nothing".to_owned(),
                found: "false".to_owned(),
                remedy: "a service runs as an account of its own unless root is written: false \
                         says what is so without it, and is taken out"
                    .to_owned(),
            }
            .at());
        }
    }
    Ok(())
}

/// `CAP_SYS_RAWIO` only beside a device word, which names the hardware it
/// reaches (the coordinator's ruling of 2026-12-30 05:10 on foreignceiling's
/// review): what the capability is for -- a command passed through to a
/// disk, a model-specific register, `/dev/mem` -- each goes through a
/// device, and alone it is void, as `PrivateDevices=`, which a service
/// granted no device has, takes it out of the bounding set again
/// (systemd.exec(5)). Port input and output of its own (`ioperm`, `iopl`,
/// `@raw-io`) is never opened for a service of the project's.
fn raw_hardware_beside_its_device(path: &str, service: &Service) -> Result<(), Error> {
    let Some(raw) = service
        .capabilities
        .iter()
        .find(|capability| capability.value == GrantedCapability::SysRawio)
    else {
        return Ok(());
    };
    if !service.devices.is_empty() {
        return Ok(());
    }
    Err(crate::error::Invalid {
        path: path.to_owned(),
        location: at(raw),
        field: "services.capabilities".to_owned(),
        problem: "CAP_SYS_RAWIO granted with no device".to_owned(),
        expected: "CAP_SYS_RAWIO beside the device word it reaches, in devices".to_owned(),
        found: "CAP_SYS_RAWIO".to_owned(),
        remedy: "the capability reaches hardware through a device -- a disk's commands, a \
                 register, memory -- and without one it is void, as a service granted no \
                 device has a /dev of its own; name the device it is for in devices, or grant \
                 it no CAP_SYS_RAWIO"
            .to_owned(),
    }
    .at())
}

/// Its program lies where the image lays code, `/usr` or `/opt`: the one
/// place its unit executes native code from ([`Executes::TheImage`], the
/// foreign-software report's D-30), so that a binary the image did not lay
/// is never executed.
fn its_program_is_the_image_s(path: &str, service: &Service) -> Result<(), Error> {
    // A program is never without its first word ([`Program::from_words`]).
    let program = service
        .command
        .value
        .words()
        .first()
        .map_or("", String::as_str);
    if program.is_empty() || Executes::TheImage.admits(program) {
        return Ok(());
    }
    Err(crate::error::Invalid {
        path: path.to_owned(),
        location: at(&service.command),
        field: "services.command".to_owned(),
        problem: "a program outside the trees the image lays code in".to_owned(),
        expected: format!(
            "a program under {}, such as /usr/bin/tunnel",
            Executes::IMAGE.join(" or ")
        ),
        found: format!("{program:?}"),
        remedy: "a service executes native code from the image alone, which lays it under \
                 /usr and /opt and nothing on the machine writes (D-30): a binary under /var, \
                 /srv, /home, /run, /tmp or a pool is what a self-updater or a download leaves, \
                 and its unit refuses to execute it; name the program by its path under /usr, \
                 which /bin and /sbin lead to"
            .to_owned(),
    }
    .at())
}

/// Its credentials: each name once and one systemd takes for a file in
/// the credentials directory, each secret a vault reference -- whether the
/// vault holds it is checked with the rest of the references
/// ([`Config::references`]) -- and none for a service granted root, which
/// the keyring gives nothing (§12b: it takes a process of root's that asks
/// it for systemd setting a unit's credentials up).
fn credentials(path: &str, service: &Service) -> Result<(), Error> {
    for (index, credential) in service.credentials.iter().enumerate() {
        let name = &credential.value.name;
        if service.as_root() {
            return Err(invalid(
                path,
                name,
                "services.credentials.name",
                "a credential handed to a service granted root",
                "credentials for a service that runs as an account of its own",
                "the keyring takes a process of root's that asks it for systemd setting a \
                 unit's credentials up, and so gives a unit of root's none (CONTRIBUTING \
                 §12b): grant the service the capabilities it needs instead of root, or hand \
                 it no secret",
            ));
        }
        if !atomos_vault::usable_credential_name(&name.value) {
            return Err(invalid(
                path,
                name,
                "services.credentials.name",
                "not a credential's name",
                "a file name of letters, digits, -, _ and ., such as api-token",
                "the credential is a file of its name in the service's credentials directory, \
                 $CREDENTIALS_DIRECTORY/<name>: no slash, no space, no leading dot, at most 255 \
                 bytes",
            ));
        }
        if service.credentials[..index]
            .iter()
            .any(|earlier| earlier.value.name.value == name.value)
        {
            return Err(invalid(
                path,
                name,
                "services.credentials.name",
                "the same credential's name twice",
                "each credential under a name of its own",
                "two credentials of one name would be one file written twice; name each for \
                 what it is",
            ));
        }
    }
    Ok(())
}

/// What its program makes outside its state directory: each exactly one
/// kind, an absolute path in or below a directory of its own name
/// ([`kept_from`]), each of its parts of letters, digits, `.`, `_` and `-`
/// alone -- the state directory's own list splits at a space and reads a
/// `%` as a specifier --, once, and none inside another: so no path runs
/// through another's link out of the directory. A file lies beneath its
/// directory, never is it; `..` is refused with every path that needs
/// normalising.
fn state(path: &str, service: &Service) -> Result<(), Error> {
    for (index, kept) in service.state.iter().enumerate() {
        let Some(written) = kept.value.written().filter(|_| kept.value.at().is_some()) else {
            return Err(crate::error::Invalid {
                path: path.to_owned(),
                location: at(kept),
                field: "services.state".to_owned(),
                problem: "not one kind of path".to_owned(),
                expected: "exactly one of file and directory".to_owned(),
                found: "both, or neither".to_owned(),
                remedy: "say whether the program makes a file or a directory there: a file's \
                         directory is made for it, a directory itself"
                    .to_owned(),
            }
            .at());
        };
        validate_absolute_path(path, written, "services.state")?;
        let text = written.value.as_str();
        let plain = |byte: u8| byte.is_ascii_alphanumeric() || b"._-/".contains(&byte);
        if !text.bytes().all(plain) {
            return Err(invalid(
                path,
                written,
                "services.state",
                "a path with a character a unit's list of directories cannot say",
                "a path of letters, digits, '.', '_', '-' and '/', such as /etc/tunnel/node.key",
                "its place in the state directory is one of a unit's list of directories, which \
                 systemd splits at a space and in which it reads '%' as a specifier",
            ));
        }
        let own = kept_from(&service.name.value);
        if !own.iter().any(|directory| {
            text.strip_prefix(directory.as_str())
                .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
        }) {
            return Err(invalid(
                path,
                written,
                "services.state",
                "a path outside the service's own directories",
                &format!("a path in or below {}", own.join(", ")),
                "only in the image's own trees is a path the program insists on read-only, and \
                 kept in its state directory through a link; there, only in the directory of the \
                 service's own name, as the rest are read by the image's programs, root among \
                 them; under /var it writes in place, and anywhere else is no place of a \
                 service's (decision 0094): name the service for the directory its program uses",
            ));
        }
        if matches!(kept.value.at(), Some(KeptAt::File(_))) && own.iter().any(|own| own == text) {
            return Err(invalid(
                path,
                written,
                "services.state",
                "a file that is the service's own directory itself",
                &format!("a regular file beneath {}", own.join(", ")),
                "the link to the state directory would stand in the place of the directory of \
                 the service's name, a name of the image's own tree that its programs, root \
                 among them, may read (/etc/profile, /etc/sudoers): name a file in that \
                 directory",
            ));
        }
        let inside = |earlier: &str, later: &str| {
            earlier == later || later.starts_with(&format!("{earlier}/"))
        };
        if let Some(earlier) = service.state[..index]
            .iter()
            .filter_map(|earlier| earlier.value.written())
            .find(|earlier| inside(&earlier.value, text) || inside(text, &earlier.value))
        {
            return Err(invalid(
                path,
                written,
                "services.state",
                "a path kept twice",
                "each path once, and none inside another",
                &format!(
                    "{} is kept at line {} already, and a link inside a link would be the \
                     image's and the state directory's at once: keep the outer one",
                    earlier.value,
                    earlier.defined.line()
                ),
            ));
        }
    }
    Ok(())
}

/// Its state directory, `/var/lib/<name>`, is no place the machine keeps
/// state in but its own, and holds none and lies in none: read from the
/// list the machine's datasets are made from
/// ([`Config::state_directories_beside`]) -- a service named `kea` would
/// share Kea's leases with it, one named `systemd` would lie over the
/// clock's dataset, one named `rancher` over k3s's, one named `kubelet`
/// would be given the pods' volumes, one named `dpkg` the packages'
/// database.
fn its_directory_is_no_system_s(
    path: &str,
    config: &Config,
    service: &Service,
) -> Result<(), Error> {
    let name = &service.name.value;
    let state = state_of(name);
    let Some(system) = config
        .state_directories_beside(name)
        .into_iter()
        .find(|kept| super::storage::meet(&state, kept))
    else {
        return Ok(());
    };
    Err(crate::error::Invalid {
        path: path.to_owned(),
        location: at(&service.name),
        field: "services.name".to_owned(),
        problem: format!("a state directory, {state}, at the image's or atomos's own {system}"),
        expected: "a name whose directory under /var/lib is the service's alone".to_owned(),
        found: format!("{:?}", service.name.value),
        remedy: "name the service for what it serves: what it keeps is a dataset of its own, \
                 mounted at /var/lib/<name>, and a place the image or atomos keeps there is \
                 never two programs'"
            .to_owned(),
    }
    .at())
}

/// The services it requires: each by a service's name, once, and never
/// itself. Whether each is one the file declares, and whether the
/// requirements go round, is coherence.
fn requires(path: &str, service: &Service) -> Result<(), Error> {
    for required in &service.requires {
        named(
            path,
            "services.requires",
            required,
            NAME,
            "names another service of the project's, by the name it is declared with",
        )?;
        if required.value == service.name.value {
            return Err(invalid(
                path,
                required,
                "services.requires",
                "a service that requires itself",
                "the names of the other services it requires",
                "a service is started after what it requires, and nothing is started after \
                 itself; take its own name away",
            ));
        }
    }
    once(path, &service.requires, "services.requires", "service")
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

/// What it speaks, each entry once and no port twice; its networks, each
/// once; and the two together or neither.
fn speaks(path: &str, service: &Service) -> Result<(), Error> {
    for (index, spoken) in service.speaks.iter().enumerate() {
        let earlier = service.speaks[..index].iter().find_map(|earlier| {
            let theirs = earlier.value.ports();
            spoken
                .value
                .ports()
                .into_iter()
                .find(|port| theirs.contains(port))
                .map(|port| (earlier, port))
        });
        let Some((earlier, port)) = earlier else {
            continue;
        };
        // The same entry twice is the plainest case of a port twice, and
        // said as what it is.
        let (problem, expected, remedy) = if earlier.value == spoken.value {
            (
                "the same protocol twice",
                "each protocol once",
                format!(
                    "{} is written at line {} already: delete one of them, as naming it twice \
                     adds nothing",
                    earlier.value,
                    earlier.defined.line()
                ),
            )
        } else {
            (
                "the same port twice",
                "each port once",
                format!(
                    "{} answers on {} already, at line {}: one program binds a port once -- \
                     take one of them away, or write the port the other answers on after it",
                    earlier.value,
                    port.written(),
                    earlier.defined.line()
                ),
            )
        };
        return Err(crate::error::Invalid {
            path: path.to_owned(),
            location: at(spoken),
            field: "services.speaks".to_owned(),
            problem: problem.to_owned(),
            expected: expected.to_owned(),
            found: format!("{:?}", spoken.value.to_string()),
            remedy,
        }
        .at());
    }
    once(
        path,
        &service.reachable_from,
        "services.reachable_from",
        "network",
    )?;
    match (service.speaks.first(), service.reachable_from.first()) {
        (Some(spoken), None) => Err(crate::error::Invalid {
            path: path.to_owned(),
            location: at(spoken),
            field: "services.speaks".to_owned(),
            problem: "a protocol no network reaches".to_owned(),
            expected: "the networks that reach it, under reachable_from".to_owned(),
            found: format!("{:?}", spoken.value.to_string()),
            remedy: "what a service speaks is opened on the networks reachable_from names and \
                     on no other; name them, or take the protocol away if nothing is to reach \
                     the service"
                .to_owned(),
        }
        .at()),
        (None, Some(network)) => Err(invalid(
            path,
            network,
            "services.reachable_from",
            "a network that reaches nothing",
            "what the service speaks, under speaks",
            "reachable_from opens what the service speaks on the networks it names; name the \
             protocols it answers in, or take the networks away",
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
