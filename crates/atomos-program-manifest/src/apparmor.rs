// SPDX-License-Identifier: Apache-2.0

//! The `AppArmor` half of a program's walls (roadmap M4.9, Q-576, decision
//! 0323): the profile of a system service, compiled from the same manifest
//! its unit's walls are ([`crate::Walls`]) and from the reads, executions
//! and connections a trace of it recorded ([`Observed`]) -- one source, so that nothing is
//! decided twice.
//!
//! What the profile decides is what no other wall of the program decides
//! finer: the files it may read, map and execute beyond what
//! `ProtectSystem=strict` leaves readable to everybody, the capabilities,
//! the address families and socket types, mounting, reading other
//! processes, and signals. What another layer owns it leaves to that layer
//! and says so in a rule: a local socket's peer to the file system's modes
//! and the unit's groups (`unix,`), a message on the bus to the bus's own
//! policy (`dbus,`, `atomos-bus-policy`). An abstract socket, which has no
//! file, no layer decides: kernel 6.12's `AppArmor` mediates no local
//! socket, and a service in the machine's own network namespace -- the
//! resolver, the DHCP server, ingress, the time server -- reaches every
//! abstract socket there; only a unit's own namespace
//! (`PrivateNetwork=`) holds one. Its writes are the unit's writes
//! exactly -- its directories, its writable paths and the baseline's
//! temporary file systems --, which `ProtectSystem=strict` makes the only
//! ones there are; `AppArmor` holds them a second time across every exec.
//!
//! A profile is attached by its unit (`AppArmorProfile=`), never by the
//! path of its program: one program is run by several units with different
//! manifests -- `atomos-time` by five, `atomos-update` by some fifteen --
//! and `/usr/bin/sh` by many, which an attachment by path would confine
//! under one profile, and confine for a person who runs it by hand too.
//! Named after the unit it confines, the name says in every refusal the
//! kernel records which service was refused.

use std::collections::BTreeSet;
use std::fmt::Write as _;

use crate::facts::DISCONNECTED;
use crate::{
    Accounts, AddressFamily, Capability, Device, Exception, Kind, Mounting, PCR_EXTENSION, Pids,
    Preserved, ProgramManifest, Root, Slice, Trust, User,
};

/// The policy ABI every profile is written against: what `AppArmor` 4.0 and
/// later mediate, which the parser holds a profile to whatever kernel it
/// is compiled for -- the kernel's own features beyond it left
/// unmediated, never enforced by surprise on a newer kernel.
pub const ABI: &str = "abi/4.0";

/// What a program the profile confines may do with a path, as `AppArmor`
/// writes it: each letter one permission (`apparmor.d(5)`, "Access
/// Modes").
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Access {
    /// `r`: read it, or list it where it is a directory.
    Read,
    /// `mr`: read it and map it executable -- a library, or the program
    /// its manager starts under the profile.
    Map,
    /// `rw`: read and write it, and make and remove what it holds.
    Write,
    /// `rwkl`: read, write, lock and link it -- a place of the program's
    /// own, where it keeps what it locks and puts a file it wrote whole in
    /// the place of the one before by a link (`link(2)`, which `AppArmor`
    /// asks as `l` of the new name; a rename is a write of both names).
    Own,
    /// `w`: write it alone -- a device it only writes, a socket it only
    /// sends to.
    WriteOnly,
    /// `mrix`: execute it under the same profile (`ix`, inherit), having
    /// read and mapped it -- a program it runs itself.
    Execute,
}

impl Access {
    /// Its letters, as `AppArmor` reads them.
    #[must_use]
    pub const fn letters(self) -> &'static str {
        match self {
            Self::Read => "r",
            Self::Map => "mr",
            Self::Write => "rw",
            Self::Own => "rwkl",
            Self::WriteOnly => "w",
            Self::Execute => "mrix",
        }
    }

    /// Whether it lets the program change what the path holds.
    #[must_use]
    pub const fn writes(self) -> bool {
        matches!(self, Self::Write | Self::Own | Self::WriteOnly)
    }

    /// Whether it lets the program execute what the path holds.
    #[must_use]
    pub const fn executes(self) -> bool {
        matches!(self, Self::Execute)
    }
}

/// A socket type, as `socket(2)` names it and `AppArmor` writes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum SocketType {
    /// `SOCK_STREAM`.
    Stream,
    /// `SOCK_DGRAM`.
    Dgram,
    /// `SOCK_SEQPACKET`.
    Seqpacket,
    /// `SOCK_RAW`.
    Raw,
}

impl SocketType {
    /// The types a family's sockets are opened with, as its protocols use
    /// them: raw sockets of IP's only where `raw` -- where
    /// [`Capability::RawSocket`] is granted, which they need.
    #[must_use]
    pub fn of(family: AddressFamily, raw: bool) -> Vec<Self> {
        match family {
            AddressFamily::Unix => vec![Self::Stream, Self::Dgram, Self::Seqpacket],
            AddressFamily::Inet | AddressFamily::Inet6 => {
                let mut kinds = vec![Self::Stream, Self::Dgram];
                if raw {
                    kinds.push(Self::Raw);
                }
                kinds
            }
            AddressFamily::Netlink | AddressFamily::Packet => vec![Self::Dgram, Self::Raw],
            // A PPPoE session's socket is a stream (`PX_PROTO_OE`), a
            // cipher's a sequence of packets (`af_alg`).
            AddressFamily::Pppox => vec![Self::Stream],
            AddressFamily::Alg => vec![Self::Seqpacket],
            AddressFamily::Bluetooth => vec![Self::Stream, Self::Dgram, Self::Seqpacket, Self::Raw],
        }
    }

    /// Its word in a profile.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Stream => "stream",
            Self::Dgram => "dgram",
            Self::Seqpacket => "seqpacket",
            Self::Raw => "raw",
        }
    }
}

/// One rule of a profile.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Rule {
    /// A path, or a pattern of paths, and what may be done with it --
    /// where `owner`, only with what the program's own user owns.
    File {
        /// Whether the rule holds only for files the program's user owns.
        owner: bool,
        /// The path, or the pattern, as `AppArmor` reads it.
        path: String,
        /// What may be done with it.
        access: Access,
    },
    /// A capability, by the kernel's name for it, lower case and without
    /// `CAP_`: `net_bind_service`.
    Capability(String),
    /// Sockets of an address family, of one type.
    Network {
        /// The family.
        family: AddressFamily,
        /// The type.
        kind: SocketType,
    },
    /// Every operation on a local socket: who may connect to which is the
    /// file system's modes and the unit's groups ([`crate::GroupAccess`]),
    /// decided there once.
    Unix,
    /// Every message on a bus: who may send what to whom is the bus's own
    /// policy (`atomos-bus-policy`), decided there once.
    Dbus,
    /// Mounting a file system of this type on a mount point the pattern
    /// names.
    Mount {
        /// The file system's type.
        fstype: &'static str,
        /// The mount points, as `AppArmor` reads them.
        at: String,
    },
    /// Unmounting what is mounted on a mount point the pattern names: the
    /// walls systemd laid in the same namespace -- `ProtectSystem=strict`'s
    /// read-only binds -- are mounts too, never to be taken away.
    Umount {
        /// The mount points, as `AppArmor` reads them.
        at: String,
    },
    /// Reading another process's state through `/proc`, which the kernel
    /// asks as a trace's read (`ptrace (read)`, `ptrace(2)`'s
    /// `PTRACE_MODE_READ`).
    TraceRead,
    /// Being read so by another process, whose own profile decides whether
    /// it may (`ptrace (readby)`).
    ReadBy,
    /// Being sent a signal by what no profile confines: its manager, which
    /// stops it.
    SignalFromItsManager,
    /// Signals between its own processes, all under this profile.
    SignalWithin,
    /// What no mount of its own namespace holds, which `AppArmor` names by
    /// no path -- a disconnected one -- and so refuses whatever the profile
    /// grants: attached beneath [`DISCONNECTED`] by the profile's flags
    /// (`attach_disconnected.path=`, `AppArmor` 4, `apparmor.d(5)`), its
    /// kind and its names read there, and nothing beneath it
    /// ([`Disconnected`]).
    Disconnected,
}

/// Why a program reaches what no mount of its own namespace holds
/// ([`ProgramManifest::disconnected`], [`Rule::Disconnected`]): taken by a
/// program in walls of its own -- a PID namespace or a `/run` of its own --
/// that does so, never by every profile (the coordinator's ruling of
/// 2026-12-30 14:55).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Disconnected {
    /// systemd's own programs ask the kind (`stat(2)`) of such a thing as
    /// they end, one for each of the two walls: `varlinkctl` in the barrier
    /// before the pools, its denials seen under QEMU with each wall taken
    /// away in turn (2026-12-30), and `systemd-creds` in
    /// atomos-ssh-host-key-seal's trace.
    SystemdAtItsEnd,
}

impl Disconnected {
    /// Why, as its profile says it.
    #[must_use]
    pub const fn because(self) -> &'static str {
        match self {
            Self::SystemdAtItsEnd => {
                "systemd's program asks the kind of what no mount of its own namespace holds as it \
                 ends (its own PID namespace, its own /run), attached beneath a place of no file \
                 (attach_disconnected.path)."
            }
        }
    }
}

/// A group of a profile's rules, and why it has them: the manifest's field
/// or the trace each comes from, said above them in the profile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Grant {
    /// Where the rules come from, one line.
    pub because: String,
    /// The rules.
    pub rules: Vec<Rule>,
}

/// The tokens a trace writes for the steps of a path that name a person, a
/// login session or a root of the machine's trust store
/// (crates/atomos-modules/data/apparmor-trace.tsv), each with the
/// `AppArmor` pattern a profile says in its place (apparmor.d(5),
/// "Globbing"): `%U`, a person's user ID, any step that begins with a
/// digit, as every user ID does; `%L`, a login session's ID, any step;
/// `%R`, the rest of a path beneath a directory of roots, every file and
/// directory there -- which root a program opens is the one a server's
/// chain ends in, or the first its store's check finds, never one a profile
/// can name. In a path a trace recorded, a `%` is a token's alone.
pub const TRACED_STEPS: [(&str, &str); 3] = [("%U", "[0-9]*"), ("%L", "*"), ("%R", "**")];

/// An access a trace of the program recorded on a running machine: a file
/// it read, a program it executed, or a local socket it connected to by
/// its path -- what a manifest does not say and a profile must (Q-576:
/// "the reads and execs a QEMU trace records"; `AppArmor` asks a connection
/// to a socket by its path as a write of the path). What it writes is its
/// unit's to say; a capability, a family or a mount a trace saw that the
/// manifest does not grant is the manifest's gap, never the trace's to
/// fill.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Observed {
    /// A file read, or a directory listed, by its path.
    Read(String),
    /// A program executed, by its path, run under the same profile.
    Executed(String),
    /// A local socket connected to, or sent to, by its path: the system
    /// bus's, another service's.
    Connected(String),
}

/// What a program's unit hands it beside its manifest, which its profile
/// must allow as well: the commands its manager runs under the profile to
/// ask whether to start it, and the sockets its manager binds for it --
/// facts of the service its module declares, not of the program's
/// manifest.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Handed {
    /// The commands asked first (`ExecCondition=`), each by its words.
    pub conditions: Vec<Vec<String>>,
    /// The sockets bound for it and handed to it as it starts
    /// (`LISTEN_FDS`, `sd_listen_fds(3)`), each by its family and type.
    pub sockets: Vec<(AddressFamily, SocketType)>,
}

/// Which of the confinement architecture's classes a program is (Q-576):
/// what decides whether, and by whom, its `AppArmor` profile is written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Class {
    /// S, a system service: confined by its unit and by the profile this
    /// module writes, enforced on every image (roadmap M4.9).
    System,
    /// T, a trusted service of a person's session -- the compositor, the
    /// greeter, the session's manager, the shell's parts, the login stack's
    /// holder of a session's console: a program on a console's screen or
    /// holding one, on a person's bus, among a person's own or in a
    /// person's slice (Q-576, refined 20:05). Its profile is the same compiler's, written with
    /// what a session holds (roadmap M4.9's second part).
    Session,
    /// A, an app: a web browser (§15.6), which the atomos sandbox confines
    /// (M22.3) and `AppArmor` holds by one coarse backstop at exec alone
    /// (Q-576, refined 20:05), never by a profile of files.
    App,
    /// The container host of a member of a site's cluster (§15.17): every
    /// wall of the baseline is lifted by the owner's grant, each container
    /// confined by its own -- containerd's profile among them (M5.88) --,
    /// and k3s itself by none, as no wall of the unit's holds it.
    ContainerHost,
    /// What loads the enforced system services' profiles before any of
    /// them starts ([`Root::Policy`], [`crate::facts::PROFILES_LOADER`]):
    /// `AppArmor`'s parser, which writes the kernel's policy and so precedes
    /// every profile it could run under. Its unit holds it -- one
    /// capability, the profiles and the ABI it reads, no socket -- and no
    /// profile of its own.
    PolicyLoader,
}

/// Whether a system service's `AppArmor` profile holds it (roadmap M4.9;
/// decision 0323 as amended 2026-12-29).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Enforcement {
    /// Laid beside its unit, neither loaded nor attached: a profile whose
    /// trace is not whole yet, or whose service's workflows have not passed
    /// under it.
    #[default]
    Laid,
    /// Enforced: loaded into the kernel before the service starts by the
    /// one unit that loads every enforced profile of the machine
    /// ([`crate::facts::PROFILES_LOADER`], [`ProgramManifest::enforced`]),
    /// which its unit wants and is ordered after, and attached by
    /// `AppArmorProfile=` without `-`, so that the service never runs
    /// unconfined -- where its profile is not loaded, systemd does not start
    /// it, and says so naming the profile.
    Enforced,
}

/// A path the profile cannot say as it is: `AppArmor` would read it as a
/// pattern, or not at all.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("the AppArmor profile of {program} cannot say {path:?}: {why}")]
pub struct Unsayable {
    /// The program's name.
    pub program: String,
    /// The path.
    pub path: String,
    /// Why it cannot be said.
    pub why: &'static str,
}

/// What every program reads before its first instruction of its own, and
/// the pseudo devices every unit is given (`DevicePolicy=closed`): the
/// dynamic loader's cache, the libraries -- the loader among them -- in the
/// one directory of them on an amd64 image, and the null, zero, full and
/// random devices. Nothing beyond what the loader and the C library read
/// at every start: the rest a program reads is its trace's.
const EVERY_PROGRAM: &[(&str, Access)] = &[
    ("/etc/ld.so.cache", Access::Read),
    ("/usr/lib/x86_64-linux-gnu/**", Access::Map),
    ("/dev/null", Access::Write),
    ("/dev/zero", Access::Read),
    ("/dev/full", Access::Write),
    ("/dev/random", Access::Read),
    ("/dev/urandom", Access::Read),
];

/// What a program that trusts the machine's store reads to reach a server
/// of the world by its name ([`Trust::SystemStore`]; decision 0323, amended
/// 2026-12-30), read only, decided here once:
///
/// - the C library's resolver: `nsswitch.conf(5)`, `host.conf(5)`,
///   `hosts(5)`, `gai.conf(5)` and `resolv.conf(5)` -- the last, on a
///   machine that joins networks, a link to NetworkManager's file under
///   `/run`, which the kernel judges by where it leads;
/// - the trust store as atomos finds it (`atomos_cryptography::tls::trust`):
///   the directory of hashed roots, `/etc/ssl/certs`, and the certificates
///   its names link to, Debian's and those a machine adds
///   (`/usr/share/ca-certificates`, `/usr/local/share/ca-certificates`);
/// - the rest of the machine's TLS: OpenSSL's configuration, as Debian's
///   libssl reads it, and the cryptographic exceptions a project declares
///   (`atomos_cryptography::tls::exceptions::EXCEPTIONS`), whose absence
///   is no exception, and whose refusal would fail every client.
const SYSTEM_STORE: &[(&str, Access)] = &[
    ("/etc/nsswitch.conf", Access::Read),
    ("/etc/host.conf", Access::Read),
    ("/etc/hosts", Access::Read),
    ("/etc/gai.conf", Access::Read),
    ("/etc/resolv.conf", Access::Read),
    ("/run/NetworkManager/resolv.conf", Access::Read),
    ("/etc/ssl/certs/", Access::Read),
    ("/etc/ssl/certs/**", Access::Read),
    ("/usr/share/ca-certificates/**", Access::Read),
    ("/usr/local/share/ca-certificates/**", Access::Read),
    ("/etc/ssl/openssl.cnf", Access::Read),
    ("/etc/atomos/cryptographic-exceptions", Access::Read),
];

/// The machine's accounts (passwd(5)), which a program that says it reads
/// them reads, read only ([`ProgramManifest::accounts`]).
const PASSWD: &str = "/etc/passwd";

/// Where systemd's manager hears a service that tells it it is ready, alive
/// or keeping descriptors (`sd_notify(3)`, `$NOTIFY_SOCKET`).
const NOTIFY_SOCKET: &str = "/run/systemd/notify";

/// The device nodes of a class of devices, as `DeviceAllow=` names a class
/// (`block-<name>`, `char-<name>`, the kernel's `/proc/devices`): the paths
/// udev makes for it, which `AppArmor` reads after every link is followed:
/// never a link udev adds, `/dev/rtc` or `/dev/ptp_kvm`.
/// A closed list: a class it does not know is a profile not written,
/// naming it ([`Profile::of`]).
const CLASSES: &[(&str, &[&str])] = &[
    ("sd", &["/dev/sd[a-z]*"]),
    ("virtblk", &["/dev/vd[a-z]*"]),
    // NVMe's namespaces and partitions, all of the extended major.
    ("blkext", &["/dev/nvme[0-9]*n[0-9]*"]),
    ("mmc", &["/dev/mmcblk[0-9]*"]),
    ("device-mapper", &["/dev/dm-[0-9]*"]),
    // NVMe's controllers, which take its commands.
    ("nvme", &["/dev/nvme[0-9]", "/dev/nvme[0-9][0-9]"]),
    ("ptp", &["/dev/ptp[0-9]*"]),
    ("rtc", &["/dev/rtc[0-9]*"]),
    ("alsa", &["/dev/snd/", "/dev/snd/*"]),
    ("gpiochip", &["/dev/gpiochip[0-9]*"]),
    // Serial ports on USB: an adapter's, a modem's.
    ("ttyUSB", &["/dev/ttyUSB[0-9]*"]),
    ("ttyACM", &["/dev/ttyACM[0-9]*"]),
    ("media", &["/dev/media[0-9]*"]),
    (
        "video4linux",
        &[
            "/dev/video[0-9]*",
            "/dev/v4l-subdev[0-9]*",
            "/dev/v4l-touch[0-9]*",
            "/dev/radio[0-9]*",
            "/dev/vbi[0-9]*",
            "/dev/swradio[0-9]*",
        ],
    ),
];

/// What libzfs reads of OpenZFS's module as it opens `/dev/zfs`
/// ([`Device::Zfs`]): the module's version, and the features and
/// properties the running module supports, each a directory of a file for
/// each (OpenZFS's `zfs_sysfs`), which every program of ZFS's reads before
/// its first question -- `zpool`, `zfs` and atomos's own through the
/// library. Read alone: the module's parameters are root's to write, a
/// writable path of its own where a unit is granted one.
const ZFS_MODULE: &[&str] = &[
    "/sys/module/zfs/version",
    "/sys/module/zfs/features.pool/",
    "/sys/module/zfs/features.pool/**",
    "/sys/module/zfs/properties.dataset/",
    "/sys/module/zfs/properties.dataset/**",
    "/sys/module/zfs/properties.pool/",
    "/sys/module/zfs/properties.pool/**",
    "/sys/module/zfs/properties.vdev/",
    "/sys/module/zfs/properties.vdev/**",
];

/// The partitions an update slot's link ([`Device::Slot`]) may name, which
/// `AppArmor` reads once udev's link is followed: a partition of any disk
/// the machine may start from. Which of them is the slot is the unit's to
/// hold (`DeviceAllow=`, which systemd resolves as the unit starts); the
/// profile cannot know it before the machine runs.
const SLOT_PARTITIONS: &[&str] = &[
    "/dev/sd[a-z]*[0-9]*",
    "/dev/vd[a-z]*[0-9]*",
    "/dev/nvme[0-9]*n[0-9]*p[0-9]*",
    "/dev/mmcblk[0-9]*p[0-9]*",
];

/// The `AppArmor` profile of one program ([`ProgramManifest::profile`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Profile {
    /// Its name: its program's, the unit's without `.service`.
    pub name: String,
    /// Its rules, each group with its reason, in the order the profile
    /// says them.
    pub grants: Vec<Grant>,
}

impl Profile {
    /// The profile of `program`, with what its unit hands it beside its
    /// manifest ([`Handed`]) and what its trace recorded.
    ///
    /// Each path is said as the manifest names it. `AppArmor` judges the path
    /// a link leads to, never the link -- `/bin/sh` is `/usr/bin/dash` on
    /// an image whose shell is dash --, so a program the manifest names
    /// through a link is mapped where the trace saw it mapped: the trace
    /// records the path the kernel judged.
    ///
    /// # Errors
    ///
    /// [`Unsayable`] for a path the kernel would judge otherwise than the
    /// profile names it -- one that is not absolute, holds a control
    /// character or a `.` or `..` step --, for one its parser would read
    /// as a pattern however said -- a `?` --, and for a device class or
    /// access it does not know.
    pub fn of(
        program: &ProgramManifest,
        handed: &Handed,
        observed: &[Observed],
    ) -> Result<Self, Unsayable> {
        let compiler = Compiler { program };
        let mut grants = vec![Compiler::every_program()];
        grants.extend(compiler.programs(&handed.conditions)?);
        grants.extend(compiler.directories()?);
        grants.extend(compiler.paths()?);
        grants.push(Compiler::temporary());
        grants.extend(compiler.devices()?);
        grants.push(compiler.processes());
        grants.extend(compiler.capabilities());
        grants.push(compiler.network());
        grants.extend(compiler.trust());
        grants.extend(compiler.accounts());
        grants.extend(Compiler::handed_sockets(&handed.sockets));
        grants.extend(compiler.mounts()?);
        grants.extend(compiler.disconnected()?);
        grants.push(Compiler::signals());
        grants.push(Compiler::read_by());
        grants.extend(compiler.observed(observed)?);
        // Each rule said once, under the first reason that grants it: a
        // local family's stream is every program's already, its datagrams
        // the notifying one's -- and a reason all of whose rules were said
        // before is not said again. One that grants nothing by its nature
        // stays: `RestrictAddressFamilies=none` says what the unit closed.
        let mut said = BTreeSet::new();
        grants.retain_mut(|grant| {
            let grants_any = !grant.rules.is_empty();
            grant.rules.retain(|rule| said.insert(rule.clone()));
            !grants_any || !grant.rules.is_empty()
        });
        Ok(Self {
            name: program.name.clone(),
            grants,
        })
    }

    /// Every rule, in the profile's order.
    pub fn rules(&self) -> impl Iterator<Item = &Rule> {
        self.grants.iter().flat_map(|grant| grant.rules.iter())
    }

    /// The profile as `AppArmor`'s parser reads it (`apparmor.d(5)`): the ABI
    /// it is written against, then the profile, each group of rules under
    /// its reason. The same profile makes the same bytes (§13).
    #[must_use]
    pub fn text(&self) -> String {
        // A name no mount holds is attached only where a rule reads it
        // ([`Rule::Disconnected`]), and then beneath its own place.
        let flags = if self.rules().any(|rule| *rule == Rule::Disconnected) {
            format!(" flags=(attach_disconnected, attach_disconnected.path={DISCONNECTED})")
        } else {
            String::new()
        };
        let mut out = format!(
            "# The profile of the {name} service, named as its unit is.\nabi <{ABI}>,\n\n\
             profile \"{name}\"{flags} {{\n",
            name = self.name
        );
        for grant in &self.grants {
            let _ = writeln!(out, "  # {}", grant.because);
            for rule in &grant.rules {
                let _ = writeln!(out, "  {}", line(rule, &self.name));
            }
        }
        out.push_str("}\n");
        out
    }
}

/// One rule as the profile says it, `name` the profile's own.
fn line(rule: &Rule, name: &str) -> String {
    match rule {
        Rule::File {
            owner,
            path,
            access,
        } => format!(
            "{}{path} {},",
            if *owner { "owner " } else { "" },
            access.letters()
        ),
        Rule::Capability(capability) => format!("capability {capability},"),
        Rule::Network { family, kind } => {
            format!("network {} {},", lower(family.word(), "AF_"), kind.word())
        }
        Rule::Unix => "unix,".to_owned(),
        Rule::Dbus => "dbus,".to_owned(),
        Rule::Mount { fstype, at } => format!("mount fstype={fstype} -> {at},"),
        Rule::Umount { at } => format!("umount {at},"),
        Rule::TraceRead => "ptrace (read),".to_owned(),
        Rule::ReadBy => "ptrace (readby),".to_owned(),
        Rule::SignalFromItsManager => "signal (receive) peer=unconfined,".to_owned(),
        Rule::SignalWithin => format!("signal (send, receive) peer=\"{name}\","),
        Rule::Disconnected => format!("{DISCONNECTED} r,"),
    }
}

/// A kernel's name as a profile says it: lower case, without its kind's
/// `prefix` -- `CAP_NET_RAW` is `net_raw`, `AF_INET6` is `inet6`
/// (`apparmor.d(5)`), each from the one name the unit writes too.
fn lower(name: &str, prefix: &str) -> String {
    name.strip_prefix(prefix)
        .unwrap_or(name)
        .to_ascii_lowercase()
}

/// What compiles one profile.
struct Compiler<'a> {
    /// The program.
    program: &'a ProgramManifest,
}

impl Compiler<'_> {
    /// The literal path `path`, followed by `pattern` -- `""`, `"/"`,
    /// `"/**"`, a pattern `AppArmor` reads as one --, as a rule says it: as it
    /// is where every character of the path is one `AppArmor` reads as itself,
    /// otherwise in quotes, with each character of its patterns' and of its
    /// quoting escaped (`apparmor.d(5)`, "Globbing"), so that the path names
    /// itself and nothing else -- a `%` in it is no specifier, as the unit
    /// builder escapes it for systemd. A `?` it cannot say: `AppArmor` 4.1's
    /// parser drops the escape before it and reads a pattern.
    fn said(&self, path: &str, pattern: &str) -> Result<String, Unsayable> {
        let unsayable = |why| Unsayable {
            program: self.program.name.clone(),
            path: path.to_owned(),
            why,
        };
        if !path.starts_with('/') {
            return Err(unsayable("not an absolute path"));
        }
        if path.chars().any(char::is_control) {
            return Err(unsayable("a control character"));
        }
        if path.contains('?') {
            return Err(unsayable(
                "a question mark, which AppArmor 4.1's parser makes a pattern of even escaped \
                 (measurement 0510)",
            ));
        }
        if path.split('/').any(|step| step == ".." || step == ".") {
            return Err(unsayable(
                "a step of . or .., which the path the kernel judges holds none of: the profile \
                 would name a path no access has",
            ));
        }
        if path.chars().all(|c| {
            c.is_ascii_alphanumeric() || matches!(c, '/' | '.' | '_' | '-' | '+' | ':' | '=' | '@')
        }) {
            return Ok(format!("{path}{pattern}"));
        }
        let mut quoted = String::from("\"");
        for c in path.chars() {
            if matches!(c, '\\' | '"' | '*' | '[' | ']' | '{' | '}' | '^') {
                quoted.push('\\');
            }
            quoted.push(c);
        }
        quoted.push_str(pattern);
        quoted.push('"');
        Ok(quoted)
    }

    /// A path a trace recorded, said: each step's token that stands for a
    /// person's user ID, a login session's ID or a root of the trust store
    /// ([`TRACED_STEPS`]) the pattern of every one, the rest as
    /// [`Self::said`] says it. A profile that named the test guest's person
    /// or session would refuse everyone else (archreview-r144-9 (b)), and
    /// one that named the root its trace's server chained to, every other
    /// server.
    fn said_traced(&self, path: &str) -> Result<String, Unsayable> {
        let said = self.said(path, "")?;
        Ok(TRACED_STEPS
            .iter()
            .fold(said, |said, (token, pattern)| said.replace(token, pattern)))
    }

    /// The rules of a tree: the path itself -- a directory, or, where
    /// `directory` is false, a file or a directory, as the unit's directive
    /// takes either -- and everything beneath it.
    fn tree(&self, path: &str, access: Access, directory: bool) -> Result<Vec<Rule>, Unsayable> {
        let path = path.trim_end_matches('/');
        let mut patterns = vec!["/", "/**"];
        if !directory {
            patterns.insert(0, "");
        }
        patterns
            .into_iter()
            .map(|pattern| {
                Ok(Rule::File {
                    owner: false,
                    path: self.said(path, pattern)?,
                    access,
                })
            })
            .collect()
    }

    /// What every program reads at its start ([`EVERY_PROGRAM`]), and the
    /// stream its manager hands it as its standard output and error -- the
    /// journal's, a local socket whatever families its unit allows: written
    /// on, never made.
    fn every_program() -> Grant {
        let mut rules: Vec<Rule> = EVERY_PROGRAM
            .iter()
            .map(|(path, access)| Rule::File {
                owner: false,
                path: (*path).to_owned(),
                access: *access,
            })
            .collect();
        rules.push(Rule::Network {
            family: AddressFamily::Unix,
            kind: SocketType::Stream,
        });
        Grant {
            because: "Every program: the loader's cache, the libraries, the pseudo devices \
                      (DevicePolicy=closed), and the journal's stream as its standard output \
                      and error."
                .to_owned(),
            rules,
        }
    }

    /// The programs its manager starts under the profile: its own, each
    /// command run before, after and instead of it, and each it is asked
    /// whether to start by (`conditions`).
    fn programs(&self, conditions: &[Vec<String>]) -> Result<Option<Grant>, Unsayable> {
        let program = self.program;
        let mut paths: Vec<String> = Vec::new();
        let starts = std::iter::once(program.argv())
            .chain(program.commands.iter().map(|command| command.argv.clone()))
            .chain(program.start_before.iter().cloned())
            .chain(program.start_after.iter().cloned())
            .chain(program.stop_after.iter().cloned())
            .chain(std::iter::once(program.reload.clone()))
            .chain(conditions.iter().cloned());
        for argv in starts {
            if let Some(first) = argv.first() {
                let path = self.said(first, "")?;
                if !paths.contains(&path) {
                    paths.push(path);
                }
            }
        }
        paths.sort();
        Ok((!paths.is_empty()).then(|| Grant {
            because: "Its program and every command its manager runs under the profile \
                      (ExecStart= and the others)."
                .to_owned(),
            rules: paths
                .into_iter()
                .map(|path| Rule::File {
                    owner: false,
                    path,
                    access: Access::Map,
                })
                .collect(),
        }))
    }

    /// The directories its manager makes and hands to it, and its
    /// credentials. Where it starts and the file of variables it is started
    /// with are its manager's, entered and read before the program is
    /// executed under the profile (`AppArmorProfile=` takes hold at exec):
    /// neither is the program's to be granted.
    fn directories(&self) -> Result<Vec<Grant>, Unsayable> {
        let program = self.program;
        let directories = &program.directories;
        let mut grants = Vec::new();
        // A user of the moment's state is under /var/lib/private, which
        // /var/lib/<name> links to (systemd.exec(5), DynamicUser=).
        let state_root = if program.user == User::Dynamic {
            "/var/lib/private"
        } else {
            "/var/lib"
        };
        // So is its runtime directory where it outlives a run, under
        // /run/private, which /run/<name> links to: a directory kept for
        // a uid the next service may be given is kept where no other
        // service reaches it (systemd's `exec_directory_is_private`).
        let runtime_root =
            if program.user == User::Dynamic && directories.runtime_preserved != Preserved::No {
                "/run/private"
            } else {
                "/run"
            };
        for (directive, root, names, access) in [
            (
                "StateDirectory",
                state_root,
                &directories.state,
                Access::Own,
            ),
            (
                "RuntimeDirectory",
                runtime_root,
                &directories.runtime,
                Access::Own,
            ),
            (
                "ConfigurationDirectory",
                "/etc",
                &directories.configuration,
                Access::Read,
            ),
        ] {
            if names.is_empty() {
                continue;
            }
            let mut rules = Vec::new();
            for name in names {
                rules.extend(self.tree(&format!("{root}/{name}"), access, true)?);
            }
            grants.push(Grant {
                because: format!("{directive}={}", names.join(" ")),
                rules,
            });
        }
        if !program.credentials.is_empty()
            || !program.imported_credentials.is_empty()
            || !program.optional_credentials.is_empty()
        {
            // Its own, under the unit's name -- an instance's of a template
            // is the instance's, its own manifest's.
            let directory = format!("/run/credentials/{}", program.name);
            let mut rules = Vec::new();
            for pattern in [".service/", ".service/*"] {
                rules.push(Rule::File {
                    owner: false,
                    path: self.said(&directory, pattern)?,
                    access: Access::Read,
                });
            }
            grants.push(Grant {
                because: "Its credentials, which its manager hands it in a directory of its own \
                          (LoadCredential= and the others)."
                    .to_owned(),
                rules,
            });
        }
        Ok(grants)
    }

    /// The paths it may write beside its own directories, those it reads
    /// that it cannot start without, and what it is shown of the machine's
    /// `/run`.
    fn paths(&self) -> Result<Vec<Grant>, Unsayable> {
        let program = self.program;
        let mut grants = Vec::new();
        // A path another service makes is said with systemd's `-`: the
        // same path, which may not be there yet.
        let bare = |path: &String| path.strip_prefix('-').unwrap_or(path).to_owned();
        for (directive, paths, access) in [
            (
                "ReadWritePaths",
                program.writable.iter().map(bare).collect::<Vec<_>>(),
                Access::Own,
            ),
            (
                "ReadOnlyPaths",
                program.readable.iter().map(bare).collect(),
                Access::Read,
            ),
            (
                "BindPaths (its own /run)",
                program
                    .own_run
                    .iter()
                    .flatten()
                    .filter(|shown| shown.writable)
                    .map(|shown| shown.path.clone())
                    .collect(),
                Access::Own,
            ),
            (
                "BindReadOnlyPaths (its own /run)",
                program
                    .own_run
                    .iter()
                    .flatten()
                    .filter(|shown| !shown.writable)
                    .map(|shown| shown.path.clone())
                    .collect(),
                Access::Read,
            ),
        ] {
            if paths.is_empty() {
                continue;
            }
            let mut rules = Vec::new();
            for path in &paths {
                rules.extend(self.tree(path, access, false)?);
            }
            grants.push(Grant {
                because: format!("{directive}={}", paths.join(" ")),
                rules,
            });
        }
        // The measuring service it asks over that service's socket, which
        // its unit shows it of the machine's `/run` (`Root`'s case that asks
        // for a measurement, roadmap M4.60): `AppArmor` asks a connection to
        // a socket by its path as a write of the path.
        if let User::Root(case) = program.user
            && case.asks_for_a_measurement()
        {
            grants.push(Grant {
                because: format!(
                    "It asks systemd's measuring service to measure, over its socket \
                     (BindReadOnlyPaths={PCR_EXTENSION})."
                ),
                rules: vec![Rule::File {
                    owner: false,
                    path: PCR_EXTENSION.to_owned(),
                    access: Access::WriteOnly,
                }],
            });
        }
        if matches!(program.kind, Kind::Notify | Kind::Holding)
            || program.kept_descriptors.is_some()
        {
            grants.push(Grant {
                because: "It tells its manager it is ready, or hands it what it keeps, over \
                          sd_notify (Type=notify, FileDescriptorStoreMax=)."
                    .to_owned(),
                rules: vec![
                    Rule::File {
                        owner: false,
                        path: NOTIFY_SOCKET.to_owned(),
                        access: Access::WriteOnly,
                    },
                    Rule::Network {
                        family: AddressFamily::Unix,
                        kind: SocketType::Dgram,
                    },
                ],
            });
        }
        Ok(grants)
    }

    /// The baseline's temporary file systems, its own and gone when it
    /// stops: `/tmp` and `/var/tmp` (`PrivateTmp=disconnected`) and the
    /// memory it shares between its processes (`/dev/shm`).
    fn temporary() -> Grant {
        let rules = ["/tmp", "/var/tmp", "/dev/shm"]
            .into_iter()
            .flat_map(|path| {
                [
                    Rule::File {
                        owner: false,
                        path: format!("{path}/"),
                        access: Access::Read,
                    },
                    Rule::File {
                        owner: true,
                        path: format!("{path}/**"),
                        access: Access::Own,
                    },
                ]
            })
            .collect();
        Grant {
            because: "Its own temporary file systems (PrivateTmp=disconnected, \
                      TemporaryFileSystem=/dev/shm)."
                .to_owned(),
            rules,
        }
    }

    /// The devices it is granted, each node a rule.
    fn devices(&self) -> Result<Option<Grant>, Unsayable> {
        let program = self.program;
        let mut devices = program.devices.clone();
        devices.sort_unstable();
        devices.dedup();
        let mut rules = Vec::new();
        let mut said = Vec::new();
        for device in devices {
            if let Device::Slot(_) = device {
                for pattern in SLOT_PARTITIONS {
                    rules.push(Rule::File {
                        owner: false,
                        path: (*pattern).to_owned(),
                        access: Access::Write,
                    });
                }
                said.push("a slot's partitions".to_owned());
                continue;
            }
            for directive in device.directives() {
                let unknown = |why| Unsayable {
                    program: program.name.clone(),
                    path: directive.clone(),
                    why,
                };
                let (node, access) = directive
                    .rsplit_once(' ')
                    .ok_or_else(|| unknown("a device's line without its access"))?;
                let access = match access {
                    "r" => Access::Read,
                    "w" => Access::WriteOnly,
                    "rw" => Access::Write,
                    _ => return Err(unknown("an access to a device other than r, w and rw")),
                };
                let paths: Vec<String> = if let Some(class) = node
                    .strip_prefix("block-")
                    .or_else(|| node.strip_prefix("char-"))
                {
                    CLASSES
                        .iter()
                        .find(|(name, _)| *name == class)
                        .map(|(_, paths)| paths.iter().map(|path| (*path).to_owned()).collect())
                        .ok_or_else(|| Unsayable {
                            program: program.name.clone(),
                            path: node.to_owned(),
                            why: "a class of devices the profile's table does not name",
                        })?
                } else {
                    vec![self.said(node, "")?]
                };
                rules.extend(paths.into_iter().map(|path| Rule::File {
                    owner: false,
                    path,
                    access,
                }));
                said.push(directive);
            }
            if device == Device::Zfs {
                rules.extend(ZFS_MODULE.iter().map(|path| Rule::File {
                    owner: false,
                    path: (*path).to_owned(),
                    access: Access::Read,
                }));
                said.push("and what libzfs reads of its module".to_owned());
            }
        }
        Ok((!rules.is_empty()).then(|| Grant {
            because: format!("DeviceAllow={}", said.join(", ")),
            rules,
        }))
    }

    /// What it reads of the processes: its own, under `/proc`; and, where
    /// its unit shows it others' ([`crate::Walls`], `ProtectProc=` left out)
    /// -- the keyring, the password agent, a service that reads its
    /// callers, the grant of realtime scheduling --, theirs, which the
    /// kernel asks as a trace's read of them.
    fn processes(&self) -> Grant {
        if self.program.walls().shows_other_processes() {
            Grant {
                because: "Other processes under /proc, which its unit shows it (ProtectProc= \
                          left out)."
                    .to_owned(),
                rules: vec![
                    Rule::File {
                        owner: false,
                        path: "/proc/".to_owned(),
                        access: Access::Read,
                    },
                    Rule::File {
                        owner: false,
                        path: "/proc/[0-9]*/**".to_owned(),
                        access: Access::Read,
                    },
                    Rule::TraceRead,
                ],
            }
        } else {
            Grant {
                because: "Its own processes under /proc (ProtectProc=invisible, ProcSubset=pid)."
                    .to_owned(),
                rules: vec![Rule::File {
                    owner: true,
                    path: "/proc/[0-9]*/**".to_owned(),
                    access: Access::Read,
                }],
            }
        }
    }

    /// The capabilities it is granted: its unit's bounding set, exactly.
    fn capabilities(&self) -> Option<Grant> {
        let mut capabilities = self.program.capabilities.clone();
        capabilities.sort_unstable();
        capabilities.dedup();
        let names: Vec<String> = capabilities
            .into_iter()
            .flat_map(|capability| capability.directive().split(' '))
            .map(|name| lower(name, "CAP_"))
            .collect();
        (!names.is_empty()).then(|| Grant {
            because: format!("CapabilityBoundingSet={}", names.join(" ")),
            rules: names.into_iter().map(Rule::Capability).collect(),
        })
    }

    /// The families and types of sockets it may open: its unit's families
    /// ([`crate::Walls::families`]), each with the types its protocols use;
    /// and, where it opens local sockets, their peers and the bus left to
    /// the layers that own them.
    fn network(&self) -> Grant {
        let families = self.program.walls().families();
        let raw = self.program.capabilities.contains(&Capability::RawSocket);
        let mut rules: Vec<Rule> = families
            .iter()
            .flat_map(|family| {
                SocketType::of(*family, raw)
                    .into_iter()
                    .map(|kind| Rule::Network {
                        family: *family,
                        kind,
                    })
            })
            .collect();
        if families.contains(&AddressFamily::Unix) {
            rules.push(Rule::Unix);
            rules.push(Rule::Dbus);
        }
        let words: Vec<&str> = families.iter().map(|family| family.word()).collect();
        Grant {
            because: format!(
                "RestrictAddressFamilies={}",
                if words.is_empty() {
                    "none".to_owned()
                } else {
                    words.join(" ")
                }
            ),
            rules,
        }
    }

    /// The resolver's files and the machine's trust store, read only, for a
    /// program that trusts that store ([`SYSTEM_STORE`]); nothing for any
    /// other.
    fn trust(&self) -> Option<Grant> {
        (self.program.trust == Trust::SystemStore).then(|| Grant {
            because: "Its servers reached by name and trusted by the machine's store: the \
                      resolver's files, the store and the machine's TLS configuration, read \
                      only."
                .to_owned(),
            rules: SYSTEM_STORE
                .iter()
                .map(|(path, access)| Rule::File {
                    owner: false,
                    path: (*path).to_owned(),
                    access: *access,
                })
                .collect(),
        })
    }

    /// The machine's accounts, read only, for a program that says it reads
    /// them ([`PASSWD`]); nothing for any other.
    fn accounts(&self) -> Option<Grant> {
        (self.program.accounts == Accounts::Read).then(|| Grant {
            because: "The machine's accounts, which it reads by the one reader of the account \
                      databases (decision 0290), read only."
                .to_owned(),
            rules: vec![Rule::File {
                owner: false,
                path: PASSWD.to_owned(),
                access: Access::Read,
            }],
        })
    }

    /// The sockets its manager binds and hands it, each its family and type
    /// -- whatever families its unit lets it open itself, which a handed
    /// socket is not held to (`RestrictAddressFamilies=` filters
    /// `socket(2)`) -- and, for a local one, its peers left to their owner.
    fn handed_sockets(sockets: &[(AddressFamily, SocketType)]) -> Option<Grant> {
        let mut rules: Vec<Rule> = sockets
            .iter()
            .map(|(family, kind)| Rule::Network {
                family: *family,
                kind: *kind,
            })
            .collect();
        if sockets
            .iter()
            .any(|(family, _)| *family == AddressFamily::Unix)
        {
            rules.push(Rule::Unix);
        }
        (!rules.is_empty()).then(|| Grant {
            because: "The sockets its manager binds and hands it (ListenStream= and the others)."
                .to_owned(),
            rules,
        })
    }

    /// What it mounts: a filesystem of ZFS's, in a mount namespace of its
    /// own, on a directory directly beneath the one its manifest names, and
    /// nowhere else ([`Mounting::OwnNamespace`]).
    fn mounts(&self) -> Result<Option<Grant>, Unsayable> {
        let Mounting::OwnNamespace { beneath } = self.program.mounting else {
            return Ok(None);
        };
        let at = self.said(beneath.trim_end_matches('/'), "/*/")?;
        Ok(Some(Grant {
            because: format!(
                "It mounts in a mount namespace of its own (PrivateMounts=yes, @mount), \
                 directly beneath {beneath}."
            ),
            rules: vec![
                Rule::Mount {
                    fstype: "zfs",
                    at: at.clone(),
                },
                Rule::Umount { at },
            ],
        }))
    }

    /// What no mount of its own namespace holds, read where its profile
    /// attaches it ([`Disconnected`]): for a program in walls of its own
    /// alone -- a PID namespace of its own (`PrivatePIDs=yes`) or a `/run` of
    /// its own (`TemporaryFileSystem=/run`) --, where such a thing is.
    fn disconnected(&self) -> Result<Option<Grant>, Unsayable> {
        let Some(why) = self.program.disconnected else {
            return Ok(None);
        };
        let program = self.program;
        let (own_pids, own_run) = match program.user {
            User::Root(case) => (
                case.shares_processes().is_none(),
                program.own_run.is_some() || case.local_sockets(),
            ),
            _ => (program.pids == Pids::Own, program.own_run.is_some()),
        };
        if !(own_pids || own_run) {
            return Err(Unsayable {
                program: program.name.clone(),
                path: DISCONNECTED.to_owned(),
                why: "a name no mount holds is attached for a program in walls of its own alone: \
                      a PID namespace or a /run of its own",
            });
        }
        Ok(Some(Grant {
            because: why.because().to_owned(),
            rules: vec![Rule::Disconnected],
        }))
    }

    /// The signals it takes from its manager, which stops it, and those its
    /// own processes send each other.
    fn signals() -> Grant {
        Grant {
            because: "The signals its manager stops it with, and those among its own processes."
                .to_owned(),
            rules: vec![Rule::SignalFromItsManager, Rule::SignalWithin],
        }
    }

    /// Its processes read by another's: `AppArmor` asks a read of a process
    /// of both profiles, the reader's `ptrace (read)` and the read one's
    /// `ptrace (readby)`. Who may read is the reader's to decide, once --
    /// its own unit shows it the others' processes ([`Self::processes`]) --,
    /// so every profile may be read by any; one without would refuse the
    /// keyring its read of a confined caller.
    fn read_by() -> Grant {
        Grant {
            because: "Read under /proc by a service its own profile lets read others (ptrace \
                      (read)), which decides that once."
                .to_owned(),
            rules: vec![Rule::ReadBy],
        }
    }

    /// What its trace recorded: each file it read, each program it
    /// executed, under the same profile, and each socket it connected to.
    fn observed(&self, observed: &[Observed]) -> Result<Option<Grant>, Unsayable> {
        let mut rules = Vec::new();
        for access in observed {
            let (path, access) = match access {
                Observed::Read(path) => (path, Access::Read),
                Observed::Executed(path) => (path, Access::Execute),
                Observed::Connected(path) => (path, Access::WriteOnly),
            };
            let rule = Rule::File {
                owner: false,
                path: self.said_traced(path)?,
                access,
            };
            if !rules.contains(&rule) {
                rules.push(rule);
            }
        }
        rules.sort();
        Ok((!rules.is_empty()).then(|| Grant {
            because: "What its trace recorded it reading, executing and connecting to.".to_owned(),
            rules,
        }))
    }
}

impl ProgramManifest {
    /// Which class of the confinement architecture it is ([`Class`]).
    #[must_use]
    pub fn class(&self) -> Class {
        match self.exception {
            Some(Exception::Browser) => Class::App,
            Some(Exception::ContainerHost) => Class::ContainerHost,
            _ if self.user == User::Root(Root::Policy) => Class::PolicyLoader,
            _ if self.session.is_some()
                || self.console.is_some()
                || self.user == User::Root(Root::ConsoleHolder)
                || self.person_bus.is_some()
                || self.persons_own.is_some()
                || matches!(self.slice, Slice::Account(_) | Slice::Session(_)) =>
            {
                Class::Session
            }
            _ => Class::System,
        }
    }

    /// Whether its profile is enforced: a system service's whose
    /// enforcement says so ([`Enforcement::Enforced`]), which the profiles'
    /// loader ([`crate::facts::PROFILES_LOADER`]) loads before it starts;
    /// no other program's, whose profile, if it has one, is laid alone.
    #[must_use]
    pub fn enforced(&self) -> bool {
        self.apparmor == Enforcement::Enforced && self.class() == Class::System
    }

    /// Its `AppArmor` profile ([`Profile::of`]).
    ///
    /// # Errors
    ///
    /// As [`Profile::of`].
    pub fn profile(&self, handed: &Handed, observed: &[Observed]) -> Result<Profile, Unsayable> {
        Profile::of(self, handed, observed)
    }
}
