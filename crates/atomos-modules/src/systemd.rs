// SPDX-License-Identifier: Apache-2.0

//! `systemd-unit` — the one place a unit is written.
//!
//! The second of [§5a]'s base modules, and the one that proves why they are
//! worth having. Every service atomos runs goes through here, so the
//! [§12] baseline is applied to all of them without anybody remembering it:
//! a module that wrote its own unit could forget `NoNewPrivileges`, and a
//! module that calls this one **cannot**, because there is no argument for it.
//!
//! ## Two levels
//!
//! This is the internal face, and [§5b] says it is the large one. It can
//! express what a service *is* — how it starts, what it may reach, what it
//! needs to write, which capabilities it was granted — because the callers are
//! very different from one another: something that keeps a DNS record current,
//! something that serves DNS, something that terminates TLS and something that
//! runs a web application all want a unit, and they want different units.
//!
//! What it cannot express is the baseline. That is not an omission, it is the
//! rule: *everything the underlying thing can do, minus everything the project
//! has already decided.*
//!
//! ## What is decided
//!
//! | | Why it is not an argument |
//! | --- | --- |
//! | The [§12] hardening baseline | A service that could turn it off is a service that eventually does |
//! | A user of its own, never `root` | The one decision that makes every other one smaller |
//! | Where the file goes, and how it is enabled | A unit somewhere else is a unit nothing starts |
//!
//! [§5a]: ../../../CONTRIBUTING.md
//! [§5b]: ../../../CONTRIBUTING.md
//! [§12]: ../../../CONTRIBUTING.md

use std::collections::BTreeMap;
use std::fmt::Write as _;

use atomos_config::accounts::LEAVES_NOTHING;
use atomos_config::schema::Config;
// The name systemd insists a unit for this path has: the schema's, which
// refuses a mount point it cannot name a unit after before anything is built.
use atomos_config::schema::mounts::escaped_path;
use atomos_modulekit::build::Build;
use atomos_modulekit::effects::Place;
use atomos_modulekit::material::Generated;
use atomos_modulekit::module::{Error, Module};
use atomos_modulekit::rootfs::Rootfs;
use atomos_modulekit::step::Step;

use crate::systemfile::{self, SystemFile};

/// The name the configuration and the build log use.
pub const ID: &str = "systemd-unit";

/// Where units live. `/etc`, not `/usr`, because these are this machine's
/// units and not the distribution's.
pub(crate) const DIRECTORY: &str = "/etc/systemd/system";

// --- what a caller describes -------------------------------------------

/// A service, as richly as a caller may need one.
#[derive(Debug, Clone)]
pub struct Service {
    /// The unit's name, without `.service`.
    pub name: String,
    /// One line, shown by `systemctl status`.
    ///
    /// Written as it is, with `%` escaped. A line break or a backslash at the
    /// end would make it more than one line, and nothing here can write
    /// that: the check step refuses such a kiosk program (`kiosk.command`),
    /// which the kiosk's names, and every other caller writes its own
    /// literal.
    pub description: String,
    /// The program and its arguments, as the program is to receive them.
    ///
    /// Each word is escaped on the way into the unit, so whatever a word says
    /// reaches the program as that word. The program is an
    /// absolute path, because a first word that began with `-`, `@`, `+`, `:`
    /// or `!` would be read as a prefix rather than as the program.
    pub start: Vec<String>,
    /// What to run before it, in order. Each runs to completion first.
    pub start_before: Vec<Vec<String>>,
    /// What to run once it is up, in order (`ExecStartPost=`): each runs to
    /// completion, and the service counts as started -- what is ordered after
    /// it waits -- only once the last has. One that fails fails the start.
    pub start_after: Vec<Vec<String>>,
    /// What to run once it has stopped, in order -- however it stopped:
    /// finished, failed, stopped or killed at its time limit. What a run
    /// leaves that must not outlive it is taken away here, where nothing
    /// the run did can keep it from happening.
    pub stop_after: Vec<Vec<String>>,
    /// How systemd decides the service is up.
    pub kind: Kind,
    /// Who it runs as.
    pub user: User,
    /// Why a user of the moment that reaches ZFS, or may write a path beside
    /// its own directories, makes nothing that outlasts it -- one line, said
    /// in its unit as `X-AtomosLeavesNothing=`, which systemd reads past and
    /// the build's audit of the finished image reads (§12b). Nothing for any
    /// other service, which has nothing to declare.
    pub leaves_nothing: Option<String>,
    /// What it does when it stops.
    pub restart: Restart,
    /// How it is told to stop.
    pub stopped: Stopped,
    /// The directory it starts in, if it cares.
    pub working_directory: Option<String>,
    /// Variables it is started with.
    pub environment: BTreeMap<String, String>,
    /// What systemd reads into the unit's own credential directory as it
    /// starts it: the credential's name, and where it is read from -- a file,
    /// or a socket that answers with it, as the keyring does (decision
    /// 0033). In memory, the service's alone, and gone when it stops.
    pub credentials: Vec<(String, String)>,
    /// What it may reach over the network.
    pub network: Network,
    /// Whether it asks the kernel over netlink (rtnetlink(7)): an interface's
    /// addresses, and the announcement of each one added or taken away. A
    /// family of its own rather than a [`Network`], because what it reaches is
    /// the kernel, whatever the service reaches beside it.
    pub netlink: bool,
    /// Capabilities it was granted, which is a positive act and never a
    /// default.
    pub capabilities: Vec<Capability>,
    /// Groups it is in besides its own (`SupplementaryGroups=`): what it may
    /// read or reach of another service's, by that service's group -- a
    /// positive act, as a capability is.
    pub groups: Vec<String>,
    /// Devices it may reach, which is the same kind of act (§12).
    pub devices: Vec<Device>,
    /// Groups of system calls it is refused by name, beside the baseline's
    /// list of what it may make: said in the unit, so that a reader -- and a
    /// claim -- sees that a service which reaches the network and reads what
    /// a remote sends can never mount anything (M19.6).
    pub refused_calls: Vec<SystemCalls>,
    /// A `/dev` of its own, with the pseudo devices in it and nothing else:
    /// for a service granted no device, which then cannot even see what the
    /// machine has plugged in. Never beside a grant or a session, whose
    /// devices it would hide.
    pub private_devices: bool,
    /// Directories systemd creates, owns and hands to it, by kind.
    pub directories: Directories,
    /// Paths it may write that are not its own directories.
    ///
    /// The escape from `ProtectSystem=strict`, and deliberately a list of
    /// exceptions rather than a switch: each one is visible in the unit and
    /// in review.
    pub writable: Vec<String>,
    /// Paths it reads that it cannot start without: a path missing is a unit
    /// that does not start and says why, rather than a service that answers
    /// with nothing. Read-only, as everything outside its own directories is
    /// under `ProtectSystem=strict`.
    pub readable: Vec<String>,
    /// How much of the machine it may use.
    pub limits: Limits,
    /// Units it starts after.
    pub after: Vec<String>,
    /// Units that start after it: each waits until it has started, or
    /// failed to.
    pub before: Vec<String>,
    /// Units it would like, and does not need.
    pub wants: Vec<String>,
    /// Units it cannot run without.
    pub requires: Vec<String>,
    /// Units it runs while they run, and no longer (`BindsTo=`): stopped
    /// when one stops for whatever reason -- a crash among them -- where
    /// [`Service::requires`] follows a stop that was asked for alone.
    pub bound_to: Vec<String>,
    /// Paths whose filesystems it cannot run without: it starts once what is
    /// mounted there is, and not on the layer underneath. A state directory
    /// kept on a dataset is the case (Q-093).
    pub mounts: Vec<String>,
    /// What systemd asks before it starts it, each a condition's directive
    /// and its value: `("ConditionVirtualization", "kvm")`. One that does not
    /// hold skips the start, which is no failure.
    pub conditions: Vec<(String, String)>,
    /// The one case, if any, in which this unit cannot run under the
    /// baseline. A closed list, decided here rather than by the caller.
    pub exception: Option<Exception>,
    /// A login session on a console of the machine's, for a service that
    /// puts something on its screen.
    pub session: Option<Session>,
    /// What pulls it in. Empty means nothing starts it, which is right for a
    /// service a timer or a socket activates.
    pub wanted_by: Vec<String>,
    /// Whether it runs before the local filesystems are mounted, as what they
    /// are mounted from has to be -- a pool imported: none of systemd's
    /// default dependencies, which would order it after them, so that it is
    /// ordered by [`Service::after`] and [`Service::before`] alone.
    pub early: bool,
    /// What its failing does to the machine.
    pub failing: Failing,
}

/// What a service failing does to the machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Failing {
    /// Nothing but the unit failed, said in the journal: what depends on it
    /// does not start, and the rest of the machine runs on.
    Said,
    /// The machine stops (`FailureAction=halt`), the reason on its console:
    /// for what nothing may be worked around, as a vault that does not open
    /// is not (decision 0031) -- the early key that does not load (Q-399).
    Halts,
}

/// How systemd decides a service has started.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// It is up as soon as it is forked. The usual answer.
    Simple,
    /// As `Simple`, but up only once the program has been executed, so a
    /// failure to start is reported as one.
    Exec,
    /// It runs once and exits. Ordering waits for it.
    Oneshot,
    /// As `Oneshot`, and it stays active once it has exited
    /// (`RemainAfterExit`): what it set up -- its runtime directory among
    /// it -- lasts until the unit is stopped, and is gone with it.
    Standing,
    /// As `Standing`, and stopped once nothing that needs it runs
    /// (`StopWhenUnneeded=`): what it holds for another -- a backup's
    /// snapshots -- let go as soon as that one has ended, however it ended.
    Held,
    /// It tells systemd itself, over `sd_notify`.
    Notify,
    /// It is up once the program systemd started has handed itself to a
    /// child and exited (`Type=forking`): a daemon's own way of saying it is
    /// ready, for one with no other -- `ssh-agent`, which binds its socket
    /// before it forks, so that what is ordered after it finds the socket
    /// there.
    Forking,
}

/// Who a service runs as.
///
/// `root` is not a name a caller may give. Running as `root` is the decision
/// that makes every other hardening decision smaller, so it is a **closed
/// list of cases** ([`Root`]), each argued once in this file, as
/// [`Exception`] is ([§12b]: never as `root` unless there is no other way) --
/// and only ever with no socket at all ([`install`] refuses one that has a
/// network): systemd and D-Bus take any process of root's for an
/// administrator, whatever its capabilities.
///
/// A user of the moment, [`User::Dynamic`], **leaves nothing behind**: its
/// uid is handed to the next service that starts once it stops, so anything
/// it left would be that service's. One that reaches ZFS, or may write a
/// path beside the directories systemd makes and hands to it, says so
/// positively, as [`Service::leaves_nothing`]; [`install`] refuses one that
/// does not, and one that makes a dataset whatever it says.
///
/// [§12b]: ../../../CONTRIBUTING.md
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum User {
    /// A user systemd makes up for the life of the service and takes away
    /// afterwards. Nothing in `/etc/passwd`, nothing to clean up, and nothing
    /// for a later service to inherit.
    Dynamic,
    /// A named account, for a service that has to own files between boots.
    /// The account is another module's business; this only runs as it.
    /// Never `root`, which is [`User::Root`]'s.
    Fixed(String),
    /// `root`, for one of the cases that cannot be done as anybody else --
    /// with only the capabilities the service is granted, under the whole
    /// baseline, and no network.
    Root(Root),
}

/// Why a service runs as `root`: a closed list of cases, each one where a
/// user of the moment would leave what it makes to whoever is given its uid
/// next, and a named account would be the wrong owner.
///
/// What `root` adds to a confined service is ownership: what it makes is
/// root's. Its powers stay the capabilities it is granted -- the bounding
/// set is the grant, as for every other unit -- `ProtectSystem=strict` still
/// makes everything but its own paths read-only, and it opens no socket of
/// any family: root reaching `/run/systemd/private` or D-Bus is root.
///
/// And it signals nobody: each process it runs is the first of a PID
/// namespace of its own (`PrivatePIDs=yes`, systemd 257). `kill(2)` lets a
/// process signal every one whose real or saved uid is its own, capability
/// or none -- for root, the keyring, journald and PID 1, which takes
/// `SIGINT` for the console's three keys and reboots. In its own namespace
/// `kill(-1)` reaches nothing and no other process has a number. A user of
/// the moment and a service account of its own share their uid with nobody,
/// so the namespace is root's alone: as the first of one, a program is given
/// no signal it has no handler for, which would change how a service that
/// keeps running is stopped -- so root runs only what runs to its end.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Root {
    /// What makes a pool or a dataset (decision 0054, Q-370). ZFS gives the
    /// root directory of a filesystem it makes to the user that made it, and
    /// mounts nothing for a user but `root`: made by a user of the moment,
    /// `/srv/home` or the runtime vault's directory would belong to a uid
    /// systemd hands to the next service it starts.
    Storage,
}

impl Root {
    /// Why, in the unit, for whoever reads it there.
    fn because(self) -> &'static str {
        match self {
            Self::Storage => {
                "makes pools and datasets, whose root directories ZFS gives to the user that \
                 makes them: they are root's, never a user's of the moment, whose uid the next \
                 service is given"
            }
        }
    }
}

/// A unit that cannot run under the baseline, named one by one.
///
/// [§12] says hardening is not switchable and [§5a] says a shared standard is
/// not a parameter. Both are kept by this being a **closed list of cases**
/// rather than a list of directives: a caller cannot ask for
/// `ProtectKernelTunables` to be lifted, it can only be one of the things this
/// project has decided cannot work without it. Adding a case is a diff in this
/// file — one place, reviewed once, visible to everyone — which is exactly
/// what §5a says an exception looks like.
///
/// The unit file says so too: what was lifted and why is written into it, so
/// somebody reading the image finds the exception rather than wondering why
/// one unit is shorter than the others.
///
/// [§12]: ../../../CONTRIBUTING.md
/// [§5a]: ../../../CONTRIBUTING.md
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Exception {
    /// A web browser (Q-109). It compiles the pages' scripts while it runs,
    /// which `MemoryDenyWriteExecute` exists to stop, reads what processor and
    /// memory the
    /// machine has from `/proc`, and confines every page it shows in
    /// namespaces of its own, behind a root of nothing: so
    /// `MemoryDenyWriteExecute` and `ProcSubset` are lifted, `RestrictNamespaces`
    /// is narrowed to the three its sandbox is made of rather than lifted, and
    /// `chroot` is the one system call it makes beyond the baseline's set.
    /// Each was measured: Chromium does not start without any of them, nor
    /// with fewer namespaces.
    Browser,
}

impl Exception {
    /// Whether one baseline directive is lifted for this case.
    fn lifts(self, directive: &str) -> bool {
        match self {
            // It compiles while it runs, and it reads what processor and how
            // much memory the machine has, which /proc says beside the
            // processes.
            Self::Browser => matches!(directive, "MemoryDenyWriteExecute" | "ProcSubset"),
        }
    }

    /// System calls beyond the baseline's set this case makes.
    fn calls(self) -> &'static [&'static str] {
        match self {
            // Its sandbox shuts each page's process out of the file system by
            // changing its root to an empty directory.
            Self::Browser => &["chroot"],
        }
    }

    /// What a baseline directive says instead for this case, if it is
    /// narrowed rather than kept or lifted.
    fn narrows(self, directive: &str) -> Option<&'static str> {
        match (self, directive) {
            // A user namespace to drop its rights in, and a process and a
            // network namespace of a page's own: what Chromium's sandbox is
            // made of. The others stay closed.
            (Self::Browser, "RestrictNamespaces") => Some("user pid net"),
            _ => None,
        }
    }

    /// What is lifted, in the unit, for whoever reads it there.
    fn because(self) -> String {
        match self {
            Self::Browser => "runs a web browser and therefore has MemoryDenyWriteExecute \
                              lifted, because it compiles the scripts of the pages it shows; \
                              ProcSubset lifted, because it reads the processor and the memory \
                              the machine has from /proc; RestrictNamespaces narrowed to user, \
                              pid and net, which its sandbox confines each page in; and chroot \
                              allowed, which it shuts each page out of the file system with"
                .to_owned(),
        }
    }
}

/// A login session on one of the machine's consoles, which is what a program
/// that draws on the screen runs in (Q-109).
///
/// logind gives the session's account the console's display and input devices
/// and takes them away again when the session ends, so the service holds no
/// grant to any device for it: what it draws on is handed over, not opened.
/// The session is the account's, which is why it needs a [`User::Fixed`] one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Session {
    /// The PAM service the session is opened through, a file under
    /// `/etc/pam.d` the caller writes.
    pub pam: String,
    /// The virtual console, by number: `1` is `/dev/tty1`. Its getty makes way.
    pub console: u8,
    /// Whether what the program writes is the screen -- a program that draws
    /// in text on the console -- rather than the journal's, as a compositor's
    /// is.
    pub text: bool,
}

/// How a service is told to stop.
///
/// A closed list, as everything else here is: how a program wants to be
/// stopped is the program's, and each way is decided once.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stopped {
    /// As systemd stops anything: `SIGTERM` to every process it has, and a
    /// minute and a half before the rest.
    AsAnything,
    /// As a database server asks to be, as PostgreSQL's own documentation
    /// writes its unit: its fast shutdown, `SIGINT`, sent to the server
    /// alone, which stops its own processes -- its `SIGTERM` would wait for
    /// every client to leave -- and as long as recovering what it wrote takes,
    /// to start and to stop.
    AsADatabase,
    /// As OpenSSH's `ssh-agent` stops: `SIGTERM`, which it answers by taking
    /// its socket away and exiting with status 2 -- the end of a stop that was
    /// asked for, said as one (`SuccessExitStatus=2`), never a failure.
    AsAnSshAgent,
}

/// What happens when a service stops.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Restart {
    /// Never. For something that is meant to run once.
    Never,
    /// Whenever it stops, however it stopped.
    Always,
    /// Only when it failed.
    OnFailure,
}

/// What a service may reach.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Network {
    /// Nothing. A network namespace of its own with nothing in it.
    None,
    /// Local sockets only: a network namespace of its own, and the sockets
    /// bound to paths, which are reached across it.
    Unix,
    /// The network.
    Internet,
}

/// A capability a service was granted.
///
/// A closed list, because a capability nobody thought about is a capability
/// nobody reviewed. Each is the smallest thing that does the job it is there
/// for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Capability {
    /// Bind a port below 1024 without being root.
    BindPrivilegedPort,
    /// Configure interfaces, addresses and routes.
    ManageNetwork,
    /// Open a raw socket, which is what a DHCP client needs.
    RawSocket,
    /// Change the owner of a file.
    ChangeOwner,
    /// Become another user and group: what a daemon that starts as root needs
    /// to drop to its own account.
    SwitchUser,
    /// Set the clock: what keeping it is.
    SetClock,
    /// Read and write files whatever their permissions say, as root does.
    OverridePermissions,
    /// Send a signal to a process it did not start: what stopping the helpers
    /// it starts as somebody else needs.
    SignalOthers,
    /// Write to the audit log: what a daemon that logs a session in does.
    WriteAudit,
    /// Administer the system: what snapshotting a pool for its backup and
    /// asking a solid-state disk for its health take (Q-218).
    Administer,
    /// Act on a file as its owner, whoever owns it.
    ActAsOwner,
    /// Keep a file's set-user-id bit when changing it.
    KeepSetId,
    /// Speak to a device's hardware in its own commands: what asking a disk
    /// for its health through SCSI and ATA pass-through is (V5).
    ReachHardware,
    /// Read every file and search every directory, whatever their
    /// permissions say, and write nothing more: what backing up is (M19.6).
    ReadEverything,
}

/// A device a service may reach.
///
/// A **positive grant**, like a capability, and for the same reason (§12): a
/// service says what it needs, that appears in its unit, and a reviewer can
/// see at a glance which services touch hardware at all. The alternative —
/// taking every device away and handing some back — is a blanket the caller
/// then fights, and the fight ends with somebody turning the blanket off.
///
/// A closed list, because a device nobody thought about is a device nobody
/// reviewed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Device {
    /// `/dev/net/tun`: what a VPN sends its packets through.
    Tunnel,
    /// `/dev/kvm`: what a virtual machine runs on.
    Virtualisation,
    /// `/dev/tpmrm0`: the resource manager in front of the TPM, which is what
    /// a program should talk to rather than the chip itself.
    Tpm,
    /// `/dev/dri/renderD128`: a graphics card, for something that computes on
    /// one rather than draws with it.
    GraphicsCompute,
    /// `/dev/zfs`: what ZFS's programs ask its module through (decision
    /// 0054).
    Zfs,
    /// The machine's disks, to read and to write: SCSI and SATA disks,
    /// virtio's, and `NVMe`'s with every partition past a disk's fifteenth
    /// (`blkext`) -- what a pool is looked for on, and what ZFS opens to
    /// write as it imports one, which the kernel holds to the device policy
    /// of the process that asks.
    Disks,
}

impl Device {
    /// What the unit says, path and access: a line of `DeviceAllow=` each.
    fn directives(self) -> &'static [&'static str] {
        match self {
            Self::Tunnel => &["/dev/net/tun rw"],
            Self::Virtualisation => &["/dev/kvm rw"],
            Self::Tpm => &["/dev/tpmrm0 rw"],
            Self::GraphicsCompute => &["/dev/dri/renderD128 rw"],
            Self::Zfs => &["/dev/zfs rw"],
            Self::Disks => &["block-sd rw", "block-virtblk rw", "block-blkext rw"],
        }
    }
}

/// A group of system calls a service is refused by name.
///
/// The baseline's `@system-service` is a list of what a service may make,
/// and none of these is on it: refusing one by name says so in the unit, a
/// line a drop-in that grants it has to come after. A closed list, as
/// devices are (§12).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum SystemCalls {
    /// `@mount`: mounting a filesystem and taking it away again. Refused to
    /// what reads a backup's snapshots, which systemd mounts for it
    /// (M19.6).
    Mount,
}

impl SystemCalls {
    /// The group, as systemd names it.
    fn group(self) -> &'static str {
        match self {
            Self::Mount => "@mount",
        }
    }
}

/// Directories systemd creates and gives to the service.
///
/// The right way to give a service somewhere to write: systemd makes them with
/// the right owner and mode, they survive what they should survive, and none
/// of them needs `ProtectSystem` relaxed.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Directories {
    /// Under `/var/lib`. Survives a reboot where a dataset is mounted there;
    /// on the writable layer, which is memory, it goes with the rest (Q-093).
    pub state: Vec<String>,
    /// Under `/var/cache`. May be thrown away.
    pub cache: Vec<String>,
    /// Under `/var/log`.
    pub logs: Vec<String>,
    /// Under `/run`. Gone at reboot.
    pub runtime: Vec<String>,
    /// Under `/etc`, read-only to the service.
    pub configuration: Vec<String>,
}

/// How much of the machine a service may use.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Limits {
    /// A hard ceiling on memory, as systemd writes it: `512M`, `2G`.
    pub memory: Option<String>,
    /// A ceiling on processes and threads.
    pub tasks: Option<u32>,
    /// A share of one core, as a percentage: `50%` is half a core.
    pub cpu: Option<String>,
    /// How long it may take to start -- a oneshot, to run to its end -- as
    /// systemd writes a span: `30s`, `6h`. Past it the unit fails, said as
    /// a timeout (decision 0051's rule, on the machine).
    pub time: Option<String>,
    /// A ceiling on open files, soft and hard alike (`LimitNOFILE=`), where
    /// systemd's 1024 is too few: one for each client a daemon holds open.
    pub files: Option<u32>,
    /// Whether none of its memory may leave it for swap -- neither a swap
    /// device nor the kernel's compressed cache of one (`MemorySwapMax=0`,
    /// `MemoryZSwapMax=0`): for a service whose memory holds a secret, which
    /// a page swapped out would leave on a device root reads.
    pub unswapped: bool,
}

impl Service {
    /// A service with everything it is not asked about left alone.
    ///
    /// Starts nothing, reaches nothing, writes nothing, and is pulled in by
    /// nothing. Every field a caller does not set stays at the closed end,
    /// which is [§12]'s default rather than a convenience.
    ///
    /// [§12]: ../../../CONTRIBUTING.md
    #[must_use]
    pub fn new(name: impl Into<String>, description: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            description: description.into(),
            start: Vec::new(),
            start_before: Vec::new(),
            start_after: Vec::new(),
            stop_after: Vec::new(),
            kind: Kind::Simple,
            user: User::Dynamic,
            leaves_nothing: None,
            restart: Restart::OnFailure,
            stopped: Stopped::AsAnything,
            working_directory: None,
            environment: BTreeMap::new(),
            credentials: Vec::new(),
            network: Network::None,
            netlink: false,
            capabilities: Vec::new(),
            groups: Vec::new(),
            devices: Vec::new(),
            refused_calls: Vec::new(),
            private_devices: false,
            directories: Directories::default(),
            writable: Vec::new(),
            readable: Vec::new(),
            limits: Limits::default(),
            after: Vec::new(),
            before: Vec::new(),
            wants: Vec::new(),
            requires: Vec::new(),
            bound_to: Vec::new(),
            mounts: Vec::new(),
            conditions: Vec::new(),
            wanted_by: Vec::new(),
            exception: None,
            session: None,
            early: false,
            failing: Failing::Said,
        }
    }

    /// The program to run.
    #[must_use]
    pub fn running(mut self, argv: &[&str]) -> Self {
        self.start = argv.iter().map(|part| (*part).to_owned()).collect();
        self
    }

    /// What it may reach.
    #[must_use]
    pub fn reaching(mut self, network: Network) -> Self {
        self.network = network;
        self
    }

    /// What pulls it in.
    #[must_use]
    pub fn wanted_by(mut self, target: &str) -> Self {
        self.wanted_by.push(target.to_owned());
        self
    }

    /// One of the cases this project has decided cannot run under the
    /// baseline.
    ///
    /// Not a way to lift a directive: the argument is the *case*, and what it
    /// lifts is decided here (§5a).
    #[must_use]
    pub fn excepted(mut self, exception: Exception) -> Self {
        self.exception = Some(exception);
        self
    }
}

// --- what is decided ---------------------------------------------------

/// The directives every service gets, whatever it asked for.
///
/// [§12]'s baseline, plus the ones that cost nothing and close something. Each
/// is here because turning it off would need an argument, and there is nowhere
/// to make one.
///
/// `MemoryDenyWriteExecute` is in it, and what cannot live under it is a
/// **named exception** ([`Exception::Browser`], §15.6) rather than a field: a
/// caller says what it is running, not which directive to drop.
///
/// One that is **deliberately absent** is worth saying out loud, because its
/// absence looks like an oversight. `PrivateDevices` takes away
/// `/dev/net/tun`, which is what a VPN needs, and the block devices an
/// installer needs. Taking every device away and handing some back is a
/// blanket the caller then fights; device access is a **positive grant**,
/// like a capability ([`Device`]), and lives in the caller's description
/// where a reviewer can see it (§12).
///
/// [§12]: ../../../CONTRIBUTING.md
const BASELINE: &[(&str, &str)] = &[
    // The one that makes the others hold: no child of this can gain rights
    // the parent did not have.
    ("NoNewPrivileges", "yes"),
    // The filesystem is read-only except for what the service was given.
    ("ProtectSystem", "strict"),
    ("ProtectHome", "yes"),
    // What it writes to its temporary directories is its own, in a file
    // system in memory of its own -- a tenth of the memory, systemd's own
    // bound for one -- and gone when it stops; and so is the memory it
    // shares between its processes. Neither is the machine's, where one
    // service could fill half the memory for everybody (Q-229).
    ("PrivateTmp", "disconnected"),
    ("TemporaryFileSystem", "/dev/shm:mode=1777"),
    // A process table with nothing else in it.
    ("ProtectProc", "invisible"),
    ("ProcSubset", "pid"),
    // The kernel is not the service's business.
    ("ProtectKernelTunables", "yes"),
    ("ProtectKernelModules", "yes"),
    ("ProtectKernelLogs", "yes"),
    ("ProtectControlGroups", "yes"),
    ("ProtectClock", "yes"),
    ("ProtectHostname", "yes"),
    // No setuid binary it drops can be used to climb back out.
    ("RestrictSUIDSGID", "yes"),
    ("RemoveIPC", "yes"),
    ("RestrictRealtime", "yes"),
    ("RestrictNamespaces", "yes"),
    ("LockPersonality", "yes"),
    ("SystemCallArchitectures", "native"),
    // The set a well-behaved service uses, and nothing beyond it.
    ("SystemCallFilter", "@system-service"),
    ("SystemCallErrorNumber", "EPERM"),
    // No page is both writable and executable, so nothing this service was
    // talked into downloading becomes something it runs. The runtimes that
    // compile while they run are §15.6's named exception.
    ("MemoryDenyWriteExecute", "yes"),
    // What it creates is readable by nobody else.
    ("UMask", "0077"),
    // Devices are a positive grant (§12): the standard pseudo devices,
    // `/dev/null` and `/dev/urandom` among them, and what the caller was
    // granted -- where systemd's own default lets a unit that listed nothing
    // reach every device there is.
    ("DevicePolicy", "closed"),
];

impl Capability {
    /// The name the kernel and systemd use.
    fn directive(self) -> &'static str {
        match self {
            Self::BindPrivilegedPort => "CAP_NET_BIND_SERVICE",
            Self::ManageNetwork => "CAP_NET_ADMIN",
            Self::RawSocket => "CAP_NET_RAW",
            Self::ChangeOwner => "CAP_CHOWN",
            Self::SwitchUser => "CAP_SETUID CAP_SETGID",
            Self::SetClock => "CAP_SYS_TIME",
            Self::OverridePermissions => "CAP_DAC_OVERRIDE",
            Self::SignalOthers => "CAP_KILL",
            Self::WriteAudit => "CAP_AUDIT_WRITE",
            Self::Administer => "CAP_SYS_ADMIN",
            Self::ActAsOwner => "CAP_FOWNER",
            Self::KeepSetId => "CAP_FSETID",
            Self::ReachHardware => "CAP_SYS_RAWIO",
            Self::ReadEverything => "CAP_DAC_READ_SEARCH",
        }
    }
}

impl Kind {
    fn directive(self) -> &'static str {
        match self {
            Self::Simple => "simple",
            Self::Exec => "exec",
            Self::Oneshot | Self::Standing | Self::Held => "oneshot",
            Self::Notify => "notify",
            Self::Forking => "forking",
        }
    }
}

impl Restart {
    fn directive(self) -> &'static str {
        match self {
            Self::Never => "no",
            Self::Always => "always",
            Self::OnFailure => "on-failure",
        }
    }
}

impl Network {
    /// The address families a service may open a socket in.
    fn families(self) -> &'static str {
        match self {
            // Nothing at all, said as `none` rather than left out: an absent
            // directive allows every family, and so would an empty one.
            Self::None => "none",
            Self::Unix => "AF_UNIX",
            Self::Internet => "AF_UNIX AF_INET AF_INET6",
        }
    }
}

/// Render a service as a unit file, once [`unsayable`] has found nothing in
/// it.
///
/// Everything is in a fixed order, so that the same description produces the
/// same bytes and a unit can be compared between builds (§13).
fn render(service: &Service) -> String {
    let mut out = String::new();
    what_it_is(&mut out, service);
    what_it_does(&mut out, service);
    what_was_decided(&mut out, service);

    if !service.wanted_by.is_empty() {
        let _ = writeln!(out, "\n[Install]");
        let _ = writeln!(out, "WantedBy={}", service.wanted_by.join(" "));
    }
    out
}

/// The `[Unit]` half: what it is and what it waits for.
fn what_it_is(out: &mut String, service: &Service) {
    let _ = writeln!(out, "[Unit]");
    let _ = writeln!(
        out,
        "Description={}",
        service.description.replace('%', "%%")
    );
    if service.early {
        let _ = writeln!(out, "DefaultDependencies=no");
    }
    if service.failing == Failing::Halts {
        let _ = writeln!(out, "FailureAction=halt");
    }
    if service.kind == Kind::Held {
        let _ = writeln!(out, "StopWhenUnneeded=yes");
    }
    for (directive, units) in [
        ("Requires", &service.requires),
        ("BindsTo", &service.bound_to),
        ("Wants", &service.wants),
        ("After", &service.after),
        ("Before", &service.before),
        ("RequiresMountsFor", &service.mounts),
    ] {
        if !units.is_empty() {
            let _ = writeln!(out, "{directive}={}", units.join(" "));
        }
    }
    for (directive, value) in &service.conditions {
        let _ = writeln!(out, "{directive}={}", value.replace('%', "%%"));
    }
    if let Some(session) = &service.session {
        // The console's getty makes way, and the session starts once logins
        // are allowed at all.
        let getty = format!("getty@tty{}.service", session.console);
        let _ = writeln!(out, "Conflicts={getty}");
        let _ = writeln!(out, "After={getty} systemd-user-sessions.service");
    }
}

/// The part of `[Service]` the caller described.
fn what_it_does(out: &mut String, service: &Service) {
    let _ = writeln!(out, "\n[Service]");
    let _ = writeln!(out, "Type={}", service.kind.directive());
    if service.failing == Failing::Halts {
        // The reason the machine stops, where somebody at it reads it.
        let _ = writeln!(out, "StandardError=journal+console");
    }
    if matches!(service.kind, Kind::Standing | Kind::Held) {
        let _ = writeln!(out, "RemainAfterExit=yes");
    }
    for before in &service.start_before {
        let _ = writeln!(out, "ExecStartPre={}", command_line(before));
    }
    if !service.start.is_empty() {
        let _ = writeln!(out, "ExecStart={}", command_line(&service.start));
    }
    for after in &service.start_after {
        let _ = writeln!(out, "ExecStartPost={}", command_line(after));
    }
    for after in &service.stop_after {
        let _ = writeln!(out, "ExecStopPost={}", command_line(after));
    }
    let _ = writeln!(out, "Restart={}", service.restart.directive());
    let stopping: &[&str] = match service.stopped {
        Stopped::AsAnything => &[],
        Stopped::AsADatabase => &["KillMode=mixed", "KillSignal=SIGINT", "TimeoutSec=infinity"],
        Stopped::AsAnSshAgent => &["SuccessExitStatus=2"],
    };
    for line in stopping {
        let _ = writeln!(out, "{line}");
    }

    match &service.user {
        User::Dynamic => {
            let _ = writeln!(out, "DynamicUser=yes");
            if let Some(why) = &service.leaves_nothing {
                let _ = writeln!(out, "{LEAVES_NOTHING}={why}");
            }
        }
        User::Fixed(name) => {
            let _ = writeln!(out, "User={name}");
            let _ = writeln!(out, "Group={name}");
        }
        User::Root(case) => {
            let _ = writeln!(out, "# As root (§12b): this unit {}.", case.because());
            let _ = writeln!(out, "User=root");
            let _ = writeln!(out, "Group=root");
            // Each process it runs the first of a PID namespace of its own
            // (§12b): `kill(-1)` from root reaches every process of root's,
            // the keyring and PID 1 among them.
            let _ = writeln!(out, "PrivatePIDs=yes");
        }
    }
    if !service.groups.is_empty() {
        let _ = writeln!(out, "SupplementaryGroups={}", service.groups.join(" "));
    }
    if let Some(session) = &service.session {
        session_on_its_console(out, session);
    }

    if let Some(directory) = &service.working_directory {
        // The rest of the line as it stands, quotes and backslashes included:
        // a specifier is the one thing systemd reads into it.
        let _ = writeln!(out, "WorkingDirectory={}", directory.replace('%', "%%"));
    }
    for (name, value) in &service.environment {
        let _ = writeln!(
            out,
            "Environment={}",
            quoted(&format!("{name}={value}"), false)
        );
    }
    for (name, source) in &service.credentials {
        let _ = writeln!(out, "LoadCredential={name}:{}", source.replace('%', "%%"));
    }

    for (directive, paths) in [
        ("StateDirectory", &service.directories.state),
        ("CacheDirectory", &service.directories.cache),
        ("LogsDirectory", &service.directories.logs),
        ("RuntimeDirectory", &service.directories.runtime),
        ("ConfigurationDirectory", &service.directories.configuration),
    ] {
        if !paths.is_empty() {
            let _ = writeln!(out, "{directive}={}", listed(paths));
        }
    }
    if !service.writable.is_empty() {
        let _ = writeln!(out, "ReadWritePaths={}", listed(&service.writable));
    }
    if !service.readable.is_empty() {
        let _ = writeln!(out, "ReadOnlyPaths={}", listed(&service.readable));
    }

    limited(out, &service.limits);
}

/// How much of the machine a service may use, as its unit says it.
fn limited(out: &mut String, limits: &Limits) {
    for (directive, value) in [
        ("MemoryMax", limits.memory.as_ref()),
        ("CPUQuota", limits.cpu.as_ref()),
    ] {
        if let Some(value) = value {
            let _ = writeln!(out, "{directive}={value}");
        }
    }
    if let Some(tasks) = limits.tasks {
        let _ = writeln!(out, "TasksMax={tasks}");
    }
    if let Some(time) = &limits.time {
        let _ = writeln!(out, "TimeoutStartSec={time}");
    }
    if let Some(files) = limits.files {
        let _ = writeln!(out, "LimitNOFILE={files}");
    }
    if limits.unswapped {
        let _ = writeln!(out, "MemorySwapMax=0\nMemoryZSwapMax=0");
    }
}

/// A session opened through PAM on its console, which the service holds as
/// its terminal: what logind needs to make the session the console's, and to
/// hand it the screen.
fn session_on_its_console(out: &mut String, session: &Session) {
    let tty = format!("tty{}", session.console);
    let _ = writeln!(out, "PAMName={}", session.pam);
    let _ = writeln!(out, "TTYPath=/dev/{tty}");
    for directive in ["TTYReset", "TTYVHangup", "TTYVTDisallocate"] {
        let _ = writeln!(out, "{directive}=yes");
    }
    // It has to be the console's, or it is not the session on the screen.
    let _ = writeln!(out, "StandardInput=tty-fail");
    // What it makes under /run is the account's alone, as a session's runtime
    // directory is.
    let _ = writeln!(out, "RuntimeDirectoryMode=0700");
    let _ = writeln!(
        out,
        "StandardOutput={}",
        if session.text { "tty" } else { "journal" }
    );
    let _ = writeln!(out, "StandardError=journal");
    let _ = writeln!(out, "UtmpIdentifier={tty}");
    let _ = writeln!(out, "UtmpMode=user");
}

/// A command as systemd reads it back: the same words, in the same order.
fn command_line(argv: &[String]) -> String {
    argv.iter()
        .map(|part| word(part))
        .collect::<Vec<_>>()
        .join(" ")
}

/// One word of a command line, escaped so that systemd hands the program
/// exactly this word.
///
/// systemd does five things to a command line that a list of words does not
/// want: it splits it on whitespace, takes quotes away, resolves C escapes,
/// replaces `%` specifiers when it loads the unit and `$` variables when it
/// starts it, and reads a `;` on its own as the end of one command and the
/// start of the next. Each of them is undone here, and nothing else is
/// changed, so a word nobody would have to escape is written as it is.
fn word(text: &str) -> String {
    if text == ";" {
        return "\\;".to_owned();
    }
    quoted(text, true)
}

/// A word as systemd reads one that it unquotes and resolves C escapes in: a
/// command's, and an `Environment=` assignment.
///
/// Quoted when it holds a space or is empty, with every quote, backslash and
/// control character escaped and `%` doubled. `$` is doubled only where
/// systemd expands variables, which is a command line and not an assignment.
fn quoted(text: &str, expanded: bool) -> String {
    let quoted = text.is_empty() || text.contains(' ');
    let mut out = String::with_capacity(text.len() + 2);
    if quoted {
        out.push('"');
    }
    for c in text.chars() {
        match c {
            '\\' | '"' | '\'' => {
                out.push('\\');
                out.push(c);
            }
            '%' => out.push_str("%%"),
            '$' if expanded => out.push_str("$$"),
            // A line break would end the directive; any control character is
            // written as the escape systemd resolves back into it. `\x` names
            // a byte, so the ones beyond ASCII are named as characters.
            c if c.is_ascii_control() => {
                let _ = write!(out, "\\x{:02x}", u32::from(c));
            }
            c if c.is_control() => {
                let _ = write!(out, "\\u{:04x}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    if quoted {
        out.push('"');
    }
    out
}

/// Paths, or the names of directories, as `ReadWritePaths=` and
/// `StateDirectory=` and its siblings read them.
///
/// Each is unquoted, and a backslash takes the meaning away from the
/// character after it, so a quote, a backslash or a colon -- which separates a
/// directory from its link -- is escaped. Quoted whenever it holds a space or
/// anything escaped: a directory's name is read a second time, and there an
/// escaped single quote is refused unless it was inside double ones. Neither
/// resolves C escapes the way a command does, so a control character cannot be
/// written at all, and [`unsayable`] refuses it.
fn listed(paths: &[String]) -> String {
    let mut out = String::new();
    for (n, path) in paths.iter().enumerate() {
        if n > 0 {
            out.push(' ');
        }
        let quoted = path.contains([' ', '\\', '"', '\'', ':']);
        if quoted {
            out.push('"');
        }
        for c in path.chars() {
            match c {
                '\\' | '"' | '\'' | ':' => {
                    out.push('\\');
                    out.push(c);
                }
                '%' => out.push_str("%%"),
                c => out.push(c),
            }
        }
        if quoted {
            out.push('"');
        }
    }
    out
}

/// What in a service a unit file cannot say so that systemd reads it back as
/// it was given, if anything.
///
/// Each would otherwise be a unit that loads and does something else: a line
/// systemd ignores with a warning nobody reads at boot, a word that is not the
/// word, a working directory with its last space gone.
fn unsayable(service: &Service) -> Option<String> {
    if let Some(problem) = unsayable_session(service) {
        return Some(problem);
    }
    if let Some(problem) = unsayable_user(service) {
        return Some(problem);
    }
    let commands = service
        .start_before
        .iter()
        .chain([&service.start])
        .chain(&service.start_after)
        .chain(&service.stop_after);
    if let Some(word) = commands.flatten().find(|word| word.contains('\0')) {
        return Some(format!(
            "the command word {word:?} holds a NUL byte, where a program's argument ends"
        ));
    }
    for (name, value) in &service.environment {
        let mut characters = name.chars();
        let first = characters.next();
        if !first.is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
            || !characters.all(|c| c.is_ascii_alphanumeric() || c == '_')
        {
            return Some(format!(
                "the environment variable {name:?} is not a name systemd sets: letters, \
                 digits and `_`, not starting with a digit"
            ));
        }
        if value.contains('\0') {
            return Some(format!(
                "the value of {name} holds a NUL byte, where an environment variable ends"
            ));
        }
    }
    if let Some(directory) = &service.working_directory
        && (directory.contains(char::is_control) || directory.trim() != directory)
    {
        return Some(format!(
            "the working directory {directory:?} cannot be written: `WorkingDirectory=` takes \
             the rest of its line as it stands, which has no way to say a control character \
             or a space at either end"
        ));
    }
    let directories = &service.directories;
    let named = [
        &directories.state,
        &directories.cache,
        &directories.logs,
        &directories.runtime,
        &directories.configuration,
    ];
    if let Some(name) = named.into_iter().flatten().find(|name| name.contains('"')) {
        return Some(format!(
            "the directory {name:?} cannot be written: systemd reads a directory's name a \
             second time, and there a double quote cannot be escaped"
        ));
    }
    if let Some(problem) = unsayable_conditions(&service.conditions)
        .or_else(|| unsayable_time(service.limits.time.as_deref()))
        .or_else(|| unraised_files(service.limits.files))
    {
        return Some(problem);
    }
    if service.private_devices && (!service.devices.is_empty() || service.session.is_some()) {
        return Some(
            "a /dev of its own would hide the devices it was granted, or its session's console"
                .to_owned(),
        );
    }
    if let Some(path) = named
        .into_iter()
        .chain([&service.writable, &service.readable])
        .flatten()
        .find(|path| path.contains(char::is_control))
    {
        return Some(format!(
            "the path {path:?} cannot be written: a unit's list of paths resolves no escapes, \
             so it has no way to say a control character"
        ));
    }
    unloadable(
        service
            .credentials
            .iter()
            .map(|(name, source)| (name.as_str(), source.as_str())),
    )
}

/// What in who a service runs as a unit may not say, if anything: root by a
/// name, root with any socket, and a declaration that it leaves nothing
/// behind from anybody but a user of the moment, or one that is not a line.
fn unsayable_user(service: &Service) -> Option<String> {
    match &service.user {
        User::Fixed(name) if name == "root" || name.parse::<u32>() == Ok(0) => {
            return Some(format!(
                "{name:?} is root, which is never a name a service is given: it runs as root \
                 only as one of the cases this module argues (§12b)"
            ));
        }
        // systemd takes any process of root's that reaches its private
        // socket or D-Bus for an administrator, whatever its capabilities,
        // and starts what it asks for outside every confinement; a socket
        // of any family is a way there.
        User::Root(_) if families(service) != Network::None.families() => {
            return Some(format!(
                "it runs as root and may open sockets ({}), and a process of root's that \
                 reaches systemd or D-Bus is an administrator, whatever its capabilities: root \
                 reaches no network, or the service runs as an account of its own (§12b)",
                families(service)
            ));
        }
        // The first process of a PID namespace is given no signal it has no
        // handler for (pid_namespaces(7)): a program that keeps running and
        // handles none would be stopped only by `SIGKILL`, once systemd's
        // patience ran out.
        User::Root(_) if !matches!(service.kind, Kind::Oneshot | Kind::Standing | Kind::Held) => {
            return Some(
                "it runs as root and keeps running, and root runs each process the first of a \
                 PID namespace of its own, which no signal reaches that it has no handler for: \
                 root runs what runs to its end (§12b)"
                    .to_owned(),
            );
        }
        _ => {}
    }
    match &service.leaves_nothing {
        Some(_) if service.user != User::Dynamic => Some(
            "only a user of the moment says it leaves nothing behind: what anybody else leaves \
             is its own"
                .to_owned(),
        ),
        Some(why) if why.trim().is_empty() || why.contains(char::is_control) => Some(format!(
            "why it leaves nothing behind, {why:?}, is not one line that says something"
        )),
        _ => None,
    }
}

/// What in a service's login session a unit file cannot say, if anything.
fn unsayable_session(service: &Service) -> Option<String> {
    if let Some(session) = &service.session {
        if service.user == User::Dynamic {
            return Some(
                "a login session is an account's, and a dynamic user is nobody's".to_owned(),
            );
        }
        if session.pam.is_empty()
            || !session
                .pam
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Some(format!(
                "{:?} is not the name of a PAM service: lower-case letters, digits and `-`",
                session.pam
            ));
        }
        if !(1..=63).contains(&session.console) {
            return Some(format!(
                "tty{} is not a virtual console: they are numbered from 1 to 63",
                session.console
            ));
        }
    }
    None
}

/// What a user of the moment would leave behind it, if anything (§12b).
///
/// Its uid is handed to the next service systemd starts once it stops
/// (`DynamicUser=` in systemd.exec(5)), so a pool or a dataset it made, or a
/// file it left beside the directories systemd makes and hands to it, would
/// be that service's -- a defect of ownership and of security at once.
///
/// One that reaches ZFS, or may write a path beside its own directories,
/// says why it makes nothing that outlasts it: a positive declaration,
/// [`Service::leaves_nothing`], which a reviewer reads and the audit of the
/// finished image finds in its unit. Its commands are read as well, as a
/// second guard -- as written, and each script of atomos's own one runs
/// that the same step wrote -- and one that makes a pool or a dataset is
/// refused whatever it declares. The reading is no proof that one makes
/// none: a script may call another, or a program by a path it builds.
fn left_behind(rootfs: &Rootfs, service: &Service) -> Option<String> {
    if service.user != User::Dynamic {
        return None;
    }
    let reaches_zfs = service.devices.contains(&Device::Zfs);
    if service.leaves_nothing.is_none() && (reaches_zfs || !service.writable.is_empty()) {
        let what = service.writable.first().map_or_else(
            || "reaches ZFS, whose datasets' roots belong to the user that makes them".to_owned(),
            |path| format!("may write {path}"),
        );
        return Some(format!(
            "a user of the moment {what}, and says nothing of why it leaves nothing there: what \
             it left would belong to the uid the next service is given. It declares why it \
             makes nothing that outlasts it, or runs as an account that owns what it makes \
             (§12b)"
        ));
    }
    let commands = service
        .start_before
        .iter()
        .chain([&service.start])
        .chain(&service.start_after)
        .chain(&service.stop_after);
    for command in commands {
        // A script this step wrote is read back as its own work, which is
        // no read of what it was given.
        let script = command
            .first()
            .filter(|program| {
                atomos_modulekit::rootfs::key_of(program)
                    .is_ok_and(|key| rootfs.changes().contains(&key))
            })
            .and_then(|program| rootfs.read(program))
            .filter(|bytes| bytes.starts_with(b"#!"))
            .map(String::from_utf8_lossy);
        let made = makes_a_dataset(&command.join(" "))
            .or_else(|| script.as_deref().and_then(makes_a_dataset));
        if let Some(made) = made {
            return Some(format!(
                "a user of the moment runs `{made}`, and ZFS gives what it makes to the user that \
                 makes it -- the uid the next service is given: it runs as root, for storage \
                 (§12b)"
            ));
        }
    }
    None
}

/// The ZFS command in `text` that makes a pool or a dataset, as a program
/// and its subcommand, if there is one: `zpool create` or `split`, `zfs
/// create`, `clone` or `receive`. Words are split as a shell splits a plain
/// line, at blanks and at what ends a command or a group.
fn makes_a_dataset(text: &str) -> Option<String> {
    let words: Vec<&str> = text
        .split(|c: char| c.is_whitespace() || matches!(c, ';' | '&' | '|' | '(' | ')' | '{' | '}'))
        .filter(|word| !word.is_empty())
        .collect();
    words.windows(2).find_map(|pair| {
        let program = pair[0].rsplit_once('/').map_or(pair[0], |(_, name)| name);
        let makes = matches!(
            (program, pair[1]),
            ("zpool", "create" | "split") | ("zfs", "create" | "clone" | "receive" | "recv")
        );
        makes.then(|| format!("{program} {}", pair[1]))
    })
}

/// What is wrong with a time limit a unit cannot say, if anything.
fn unsayable_time(time: Option<&str>) -> Option<String> {
    time.filter(|time| !is_span(time)).map(|time| {
        format!("{time:?} is not a span of time a unit says: a number and s, min, h or d")
    })
}

/// What is wrong with a ceiling on open files, if anything: one that raises
/// nothing above systemd's own, which is what it is for.
fn unraised_files(files: Option<u32>) -> Option<String> {
    files.filter(|files| *files <= SYSTEMD_FILES).map(|files| {
        format!(
            "a ceiling of {files} open files raises nothing: systemd's own is {SYSTEMD_FILES}, \
             and a ceiling is set only above it"
        )
    })
}

/// systemd's own ceiling on a service's open files, soft (`LimitNOFILE=`).
const SYSTEMD_FILES: u32 = 1024;

/// Whether `time` is a span systemd reads as it is written: a number, not
/// nought, and one unit of time.
fn is_span(time: &str) -> bool {
    let digits = time.bytes().take_while(u8::is_ascii_digit).count();
    let (number, unit) = time.split_at(digits);
    !number.is_empty()
        && number.bytes().any(|digit| digit != b'0')
        && matches!(unit, "s" | "min" | "h" | "d")
}

/// The first of a service's conditions a unit cannot say as it was given,
/// said, if any.
fn unsayable_conditions(conditions: &[(String, String)]) -> Option<String> {
    conditions
        .iter()
        .find(|(directive, value)| !is_condition(directive) || !sayable_value(value))
        .map(|(directive, value)| {
            format!("{directive}={value:?} is not a condition a unit can say as it is")
        })
}

/// Whether `directive` is one of systemd's conditions: `Condition` and the
/// kind's name.
fn is_condition(directive: &str) -> bool {
    directive
        .strip_prefix("Condition")
        .is_some_and(|kind| !kind.is_empty() && kind.bytes().all(|b| b.is_ascii_alphanumeric()))
}

/// Whether systemd reads a condition's `value` back as it was given: the
/// parser trims a value and joins a line ending in a backslash to the next;
/// `%` starts a specifier, and is doubled on the way in.
fn sayable_value(value: &str) -> bool {
    !value.is_empty()
        && value.trim() == value
        && !value.ends_with('\\')
        && !value.chars().any(char::is_control)
}

/// The address families a service may open a socket in: what its network
/// says; for a session on the screen what a compositor needs whatever it
/// reaches -- a local socket its clients connect to, and netlink, over which
/// udev says that a screen or a keyboard came or went; and netlink for a
/// service that asks the kernel over it.
fn families(service: &Service) -> String {
    let network = service.network.families();
    let mut needed = Vec::new();
    if service.session.is_some() {
        needed.extend(["AF_UNIX", "AF_NETLINK"]);
    }
    if service.netlink {
        needed.push("AF_NETLINK");
    }
    if needed.is_empty() {
        return network.to_owned();
    }
    let mut families: Vec<&str> = network.split(' ').filter(|f| *f != "none").collect();
    for family in needed {
        if !families.contains(&family) {
            families.push(family);
        }
    }
    families.join(" ")
}

/// The part of `[Service]` this project decided, and the caller did not.
fn what_was_decided(out: &mut String, service: &Service) {
    let _ = writeln!(out, "\n# Decided by atomos, not by the service (§12).");
    // A network namespace of its own for one that reaches no network, and
    // for one that reaches local sockets alone: a socket bound to a path is
    // reached across it, as a database's is.
    if matches!(service.network, Network::None | Network::Unix) {
        let _ = writeln!(out, "PrivateNetwork=yes");
    }
    let _ = writeln!(out, "RestrictAddressFamilies={}", families(service));

    // Sorted and deduplicated: a granted capability is reviewed, and the same
    // set written two ways would read as two different grants.
    let mut capabilities: Vec<Capability> = service.capabilities.clone();
    capabilities.sort_unstable();
    capabilities.dedup();
    let granted: Vec<&str> = capabilities.iter().map(|c| c.directive()).collect();
    let _ = writeln!(out, "CapabilityBoundingSet={}", granted.join(" "));
    if !granted.is_empty() {
        let _ = writeln!(out, "AmbientCapabilities={}", granted.join(" "));
    }

    // The same, for devices, under the baseline's closed policy.
    let mut devices: Vec<Device> = service.devices.clone();
    devices.sort_unstable();
    devices.dedup();
    for directive in devices.into_iter().flat_map(Device::directives) {
        let _ = writeln!(out, "DeviceAllow={directive}");
    }
    if service.private_devices {
        let _ = writeln!(out, "PrivateDevices=yes");
    }
    // A session's console is the one device it opens itself: the screen and
    // the input are handed over by logind, opened by logind, and need no
    // grant. The policy is the
    // unit's cgroup's, which the session's processes leave for logind's scope
    // (Q-154).
    //
    // So what they may open is held where they cannot leave it, in their
    // mount namespace: a `/dev` of their own with nothing in it but the
    // pseudo devices, the console, and -- for one that draws -- the graphics
    // card and the input, whose nodes a compositor names to logind by their
    // numbers. Not the machine's disks, its memory or anything else
    // plugged in (Q-154).
    if let Some(session) = &service.session {
        let _ = writeln!(out, "DeviceAllow=/dev/tty{} rw", session.console);
        let _ = writeln!(out, "PrivateDevices=yes");
        let _ = writeln!(out, "BindPaths=/dev/tty{}", session.console);
        if !session.text {
            let _ = writeln!(out, "BindPaths=-/dev/dri -/dev/input");
        }
    }

    for (directive, value) in BASELINE {
        // An excepted unit is missing exactly the directives its case cannot
        // live with, and the unit says which and why a few lines down.
        if service
            .exception
            .is_some_and(|exception| exception.lifts(directive))
        {
            continue;
        }
        let value = service
            .exception
            .and_then(|exception| exception.narrows(directive))
            .unwrap_or(value);
        let _ = writeln!(out, "{directive}={value}");
        if *directive == "SystemCallFilter"
            && let Some(calls) = service
                .exception
                .map(Exception::calls)
                .filter(|calls| !calls.is_empty())
        {
            let _ = writeln!(out, "SystemCallFilter={}", calls.join(" "));
        }
        if *directive == "SystemCallFilter" {
            // Refused groups, sorted and deduplicated as capabilities are.
            let mut groups: Vec<SystemCalls> = service.refused_calls.clone();
            groups.sort_unstable();
            groups.dedup();
            for group in groups {
                let _ = writeln!(out, "SystemCallFilter=~{}", group.group());
            }
        }
    }

    if let Some(exception) = service.exception {
        let _ = writeln!(
            out,
            "\n# Excepted from the baseline (§12, §5a): this unit {}.",
            exception.because()
        );
    }
}

/// A filesystem mounted at boot: a mount unit, which is how this project says
/// where something is mounted -- there is no `/etc/fstab` (master prompt D-30).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mount {
    /// What is mounted, as a path the kernel's devices appear under:
    /// `/dev/disk/by-label/data`.
    pub what: String,
    /// Where: an absolute path, which also names the unit.
    pub path: String,
    /// The filesystem: `btrfs` -- or nothing, for the kernel to find out
    /// from the filesystem itself.
    pub kind: String,
    /// Its options, beside the ones every mount here has.
    pub options: Vec<String>,
    /// Why, in one line, for the unit's description and the build log.
    pub because: String,
}

/// What every mount here has: nothing on it is a device node, and nothing on
/// it runs with more rights than whoever started it (§12). Not `noexec`: a
/// service may keep what it runs where it keeps its state.
const MOUNT_OPTIONS: &[&str] = &["nodev", "nosuid"];

/// How long a mount waits for its device before it fails, and how long the
/// device is waited for at all (Q-061). A missing pool is a broken machine and
/// should look like one -- in seconds, rather than after the minute and a half
/// systemd waits for a device by default, which is a boot somebody sits out
/// rather than one somebody reports.
const MOUNT_PATIENCE: &str = "10s";

/// Write a mount unit and enable it for the local filesystems.
///
/// # Errors
///
/// [`Error::Unsupported`] for a path that is not absolute, something mounted
/// that is not a device, a line that is not one, or an option a mount unit
/// cannot list as given; [`Error::Tree`], naming the unit.
pub fn mount(rootfs: &mut Rootfs, mount: &Mount) -> Result<(), Error> {
    let refused = |problem: String| Error::Unsupported {
        module: ID,
        problem: format!("the mount at {}: {problem}", mount.path),
    };
    if let Some(problem) = unmountable(
        &mount.path,
        [
            mount.what.as_str(),
            mount.kind.as_str(),
            mount.because.as_str(),
        ],
    ) {
        return Err(refused(problem));
    }
    if !mount.what.starts_with("/dev/") {
        return Err(refused(format!(
            "{:?} is not a device: what is mounted here is a filesystem found by its UUID or its label",
            mount.what
        )));
    }
    if let Some(option) = mount
        .options
        .iter()
        .find(|option| option.is_empty() || option.contains([',', ' ', '%']))
    {
        return Err(refused(format!("{option:?} is not one mount option")));
    }

    // The device's own wait as well: one that ran on for its minute and a
    // half after the mount gave up would hold the boot's jobs for nothing.
    let device = format!("{}.device", escaped_path(&mount.what));
    systemfile::install(
        rootfs,
        &SystemFile {
            path: format!("{DIRECTORY}/{device}.d/10-atomos-patience.conf"),
            contents: format!("[Unit]\nJobRunningTimeoutSec={MOUNT_PATIENCE}\n"),
            because: format!("how long {} is waited for", mount.what),
        },
    )?;
    let mut options: Vec<&str> = MOUNT_OPTIONS.to_vec();
    options.extend(mount.options.iter().map(String::as_str));
    mount_unit(
        rootfs,
        &mount.path,
        &mount.because,
        (&mount.what, &mount.kind),
        &options.join(","),
        Waits::OnItsDevice,
    )
    .map(drop)
}

/// What a mount unit waits for, and how long.
#[derive(Clone, Copy)]
enum Waits<'a> {
    /// Its device, [`MOUNT_PATIENCE`] from when it is asked for.
    OnItsDevice,
    /// Nothing but itself: memory.
    Nothing,
    /// These units, apart by spaces, each required and waited for; then the
    /// mount, [`DATASET_PATIENCE`] at most -- and, where it waits for a key,
    /// none of a mount's default dependencies, which would order it before
    /// the local filesystems are said to be mounted.
    For(&'a str, bool),
    /// The unit that makes what is mounted, bound to and waited for, the
    /// mount [`DATASET_PATIENCE`] at most; never among the local
    /// filesystems, enabled by nothing, and taken away once nothing needs
    /// it -- before that unit is stopped.
    While(&'a str),
}

/// A ZFS dataset mounted at boot (decision 0054): `mountpoint=legacy`, so
/// that the unit, not ZFS, says where -- once what it needs has started: the
/// pool imported, its key loaded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dataset {
    /// The dataset, as ZFS names it: `data/srv`.
    pub name: String,
    /// Where: an absolute path, which also names the unit.
    pub path: String,
    /// Its options, beside the ones every mount here has.
    pub options: Vec<String>,
    /// The units it cannot be mounted without, each required and waited
    /// for: the pool's import, and its key's.
    pub needs: Vec<String>,
    /// Whether it waits for a key, which the keyring gives once the machine
    /// has started what it starts first: then it is not among the local
    /// filesystems everything else waits for, which would wait for the
    /// keyring that waits for them. A service that keeps its state there
    /// waits for it all the same.
    pub keyed: bool,
    /// Why, in one line, for the unit's description and the build log.
    pub because: String,
}

/// How long the mount of a dataset may take, once what it needs has
/// started: the import waited for the pool's disks, and a mount of what is
/// imported is no wait.
const DATASET_PATIENCE: &str = "10s";

/// Write a mount unit for a ZFS dataset, `Type=zfs` and the dataset as what
/// is mounted, and enable it for the local filesystems.
///
/// # Errors
///
/// [`Error::Unsupported`] for a path that is not absolute, a name that is no
/// dataset of a pool, a unit it needs that is no unit's name, a line that is
/// not one, or an option a mount unit cannot list as given; [`Error::Tree`],
/// naming the unit.
pub fn dataset(rootfs: &mut Rootfs, dataset: &Dataset) -> Result<(), Error> {
    let refused = |problem: String| Error::Unsupported {
        module: ID,
        problem: format!("the mount at {}: {problem}", dataset.path),
    };
    if let Some(problem) = unmountable(
        &dataset.path,
        [dataset.name.as_str(), dataset.because.as_str()],
    ) {
        return Err(refused(problem));
    }
    if !is_dataset(&dataset.name) {
        return Err(refused(format!(
            "{:?} is not a dataset of a pool: what is mounted here is <pool>/<name>",
            dataset.name
        )));
    }
    if dataset.needs.is_empty() {
        return Err(refused(
            "a dataset is mounted once its pool is imported, and no unit is named that imports \
             it"
            .to_owned(),
        ));
    }
    if let Some(unit) = dataset.needs.iter().find(|unit| !is_unit(unit)) {
        return Err(refused(format!("{unit:?} is not a unit's name")));
    }
    if let Some(option) = dataset
        .options
        .iter()
        .find(|option| option.is_empty() || option.contains([',', ' ', '%']))
    {
        return Err(refused(format!("{option:?} is not one mount option")));
    }
    let mut options: Vec<&str> = MOUNT_OPTIONS.to_vec();
    options.extend(dataset.options.iter().map(String::as_str));
    let needs = dataset.needs.join(" ");
    mount_unit(
        rootfs,
        &dataset.path,
        &dataset.because,
        (&dataset.name, "zfs"),
        &options.join(","),
        Waits::For(&needs, dataset.keyed),
    )
    .map(drop)
}

/// Whether `name` is a dataset of a pool as ZFS names one: `data/srv`.
fn is_dataset(name: &str) -> bool {
    name.split_once('/').is_some_and(|(pool, rest)| {
        !pool.is_empty()
            && !rest.is_empty()
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.:/".contains(&b))
            && !name.split('/').any(str::is_empty)
    })
}

/// A ZFS dataset, or a snapshot of one, mounted for as long as a service
/// needs it and no longer (M19.6): mounted by systemd, where every process
/// of the machine's sees it -- the one that needs it among them, which then
/// needs no power to mount -- once the unit that makes what is mounted has
/// started; taken away as soon as nothing that needs it runs, before that
/// unit is stopped. Below a directory root's alone, which systemd makes so:
/// below the place, each file is guarded by its own mode alone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Held {
    /// What is mounted, as ZFS names it: `data/srv@atomos-backup`, or
    /// `data/atomos-restore-check`.
    pub name: String,
    /// Where: an absolute path, which also names the unit.
    pub path: String,
    /// Its options, beside the ones every mount here has.
    pub options: Vec<String>,
    /// The unit that makes what is mounted, and lets it go once it is
    /// stopped.
    pub holder: String,
    /// Why, in one line, for the unit's description and the build log.
    pub because: String,
}

/// Write the mount unit of a [`Held`] dataset or snapshot, and say its name:
/// what a service that needs it requires.
///
/// # Errors
///
/// [`Error::Unsupported`] for a path that is not absolute, a name that is
/// neither a dataset of a pool nor a snapshot of one, a holder that is no
/// unit's name, a line that is not one, or an option a mount unit cannot
/// list as given; [`Error::Tree`], naming the unit.
pub fn held(rootfs: &mut Rootfs, held: &Held) -> Result<String, Error> {
    let refused = |problem: String| Error::Unsupported {
        module: ID,
        problem: format!("the mount at {}: {problem}", held.path),
    };
    if let Some(problem) = unmountable(&held.path, [held.name.as_str(), held.because.as_str()]) {
        return Err(refused(problem));
    }
    let (dataset, snapshot) = held.name.split_once('@').unwrap_or((&held.name, "x"));
    if !is_dataset(dataset)
        || snapshot.is_empty()
        || !snapshot
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.:".contains(&b))
    {
        return Err(refused(format!(
            "{:?} is neither a dataset of a pool nor a snapshot of one: what is mounted here \
             is <pool>/<name>, or <pool>/<name>@<snapshot>",
            held.name
        )));
    }
    if !is_unit(&held.holder) {
        return Err(refused(format!("{:?} is not a unit's name", held.holder)));
    }
    if let Some(option) = held
        .options
        .iter()
        .find(|option| option.is_empty() || option.contains([',', ' ', '%']))
    {
        return Err(refused(format!("{option:?} is not one mount option")));
    }
    let mut options: Vec<&str> = MOUNT_OPTIONS.to_vec();
    options.extend(held.options.iter().map(String::as_str));
    mount_unit(
        rootfs,
        &held.path,
        &held.because,
        (&held.name, "zfs"),
        &options.join(","),
        Waits::While(&held.holder),
    )
}

/// Whether `unit` is a unit's name as one is written in another's
/// dependencies: `atomos-pool-import-data.service`.
fn is_unit(unit: &str) -> bool {
    !unit.is_empty()
        && unit.contains('.')
        && unit
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.@\\:".contains(&b))
}

/// A file system in memory of its own at `path`, of `share` percent of the
/// machine's memory at most, mounted at boot and for the boot (Q-229): what
/// a service keeps there is bounded, and nobody else's -- where on the
/// writable layer it is everybody's.
///
/// Root's, and nobody else's but the service whose directory systemd makes
/// of it.
///
/// # Errors
///
/// [`Error::Unsupported`] for a path that is not absolute, a reason that is
/// not one line, or a share of memory that is none or more than all of it;
/// [`Error::Tree`], naming the unit.
pub fn in_memory(rootfs: &mut Rootfs, path: &str, share: u8, because: &str) -> Result<(), Error> {
    let problem = unmountable(path, [because]).or_else(|| {
        (!(1..=100).contains(&share))
            .then(|| format!("{share}% is not a share of memory anything can be kept in"))
    });
    if let Some(problem) = problem {
        return Err(Error::Unsupported {
            module: ID,
            problem: format!("the mount at {path}: {problem}"),
        });
    }
    // `%%`: a unit reads `%` as the start of a specifier.
    mount_unit(
        rootfs,
        path,
        because,
        ("tmpfs", "tmpfs"),
        &format!("{},size={share}%%,mode=0700", MOUNT_OPTIONS.join(",")),
        Waits::Nothing,
    )
    .map(drop)
}

/// What a mount unit cannot say of `path` and the lines beside it, if
/// anything.
fn unmountable<'a>(path: &'a str, lines: impl IntoIterator<Item = &'a str>) -> Option<String> {
    if !path.starts_with('/') || path.split('/').any(|part| part == "..") {
        return Some("not an absolute path".to_owned());
    }
    // systemd takes a value to the end of its line, trims it, joins a line
    // ending in a backslash onto the next, and reads `%` as a specifier: a
    // value with any of those is read back as something else.
    std::iter::once(path)
        .chain(lines)
        .find(|line| {
            line.chars().any(char::is_control)
                || line.contains('%')
                || line.trim() != *line
                || line.ends_with('\\')
        })
        .map(|line| format!("{line:?} cannot be one line of a unit"))
}

/// Write the unit that mounts `what` at `path` and, unless it is held for
/// what needs it, enable it for the local filesystems; say its name.
fn mount_unit(
    rootfs: &mut Rootfs,
    path: &str,
    because: &str,
    (what, kind): (&str, &str),
    options: &str,
    waits: Waits<'_>,
) -> Result<String, Error> {
    let (canonical, name) = mount_named(path);
    systemfile::install(
        rootfs,
        &SystemFile {
            path: format!("{DIRECTORY}/{name}"),
            contents: format!(
                "[Unit]\n\
                 Description={because}\n\
                 {}\
                 \n\
                 [Mount]\n\
                 What={what}\n\
                 Where={canonical}\n\
                 {}Options={options}\n\
                 {}\
                 {}",
                match waits {
                    Waits::OnItsDevice | Waits::Nothing => {
                        format!("JobTimeoutSec={MOUNT_PATIENCE}\n")
                    }
                    // Bound to what makes it, after it; stopped before it,
                    // once nothing needs it, and at the machine's stop.
                    Waits::While(holder) => format!(
                        "DefaultDependencies=no\n\
                         BindsTo={holder}\n\
                         After=local-fs-pre.target {holder}\n\
                         StopWhenUnneeded=yes\n\
                         Conflicts=umount.target\n\
                         Before=umount.target\n"
                    ),
                    // Not from when it is asked for: the import before it
                    // waits for the pool's disks, and a key for whoever
                    // types the vault's passphrase.
                    Waits::For(units, false) => format!("Requires={units}\nAfter={units}\n"),
                    // Stopped before the machine's own filesystems are, as
                    // every mount is; not ordered before them.
                    Waits::For(units, true) => format!(
                        "DefaultDependencies=no\n\
                         Requires={units}\n\
                         After=local-fs-pre.target {units}\n\
                         Conflicts=umount.target\n\
                         Before=umount.target\n"
                    ),
                },
                if kind.is_empty() {
                    String::new()
                } else {
                    format!("Type={kind}\n")
                },
                match waits {
                    Waits::For(..) => format!("TimeoutSec={DATASET_PATIENCE}\n"),
                    // The directories above the place root's alone.
                    Waits::While(_) =>
                        format!("DirectoryMode=0700\nTimeoutSec={DATASET_PATIENCE}\n"),
                    Waits::OnItsDevice | Waits::Nothing => String::new(),
                },
                match waits {
                    // Enabled by nothing: started by what needs it.
                    Waits::While(_) => String::new(),
                    Waits::OnItsDevice | Waits::Nothing | Waits::For(..) => {
                        "\n[Install]\nWantedBy=local-fs.target\n".to_owned()
                    }
                },
            ),
            because: format!("the mount at {path}"),
        },
    )?;
    if !matches!(waits, Waits::While(_)) {
        rootfs
            .link(
                &format!("{DIRECTORY}/local-fs.target.wants/{name}"),
                &format!("../{name}"),
            )
            .map_err(doing(format!("enabling {name}")))?;
    }
    Ok(name)
}

/// The path a mount at `path` is at as systemd writes it -- no empty part,
/// no `.` -- and its unit's name: systemd refuses a mount whose `Where=` is
/// not the path its name says.
fn mount_named(path: &str) -> (String, String) {
    let canonical = format!(
        "/{}",
        path.split('/')
            .filter(|part| !part.is_empty() && *part != ".")
            .collect::<Vec<_>>()
            .join("/")
    );
    let name = format!("{}.mount", escaped_path(&canonical));
    (canonical, name)
}

/// What [`in_memory`] writes for a mount at `path`: its unit, and the link
/// that enables it -- what a step that runs no program says it writes
/// (Q-106).
pub(crate) fn written_in_memory(path: &str) -> [Place; 2] {
    let (_, name) = mount_named(path);
    [
        Place::path(format!("{DIRECTORY}/{name}")),
        Place::path(format!("{DIRECTORY}/local-fs.target.wants/{name}")),
    ]
}

/// What [`install`] writes for `service`: its unit, and a link for each
/// target that wants it -- what a step that runs no program says it writes
/// (Q-106).
pub(crate) fn written_by(service: &Service) -> Vec<Place> {
    let file = format!("{}.service", service.name);
    std::iter::once(Place::path(format!("{DIRECTORY}/{file}")))
        .chain(
            service
                .wanted_by
                .iter()
                .map(|target| Place::path(format!("{DIRECTORY}/{target}.wants/{file}"))),
        )
        .collect()
}

/// Where a package's own units live.
pub(crate) const PACKAGED: &str = "/usr/lib/systemd/system";

/// systemd's own units that systemd's script enables, and every image keeps
/// as it enables them (Q-398): the login on the first console, the target the
/// network's file systems are mounted under, and the service that keeps what
/// a crash left in the firmware's store. No module installs systemd -- it
/// arrives with what needs it -- and every image has it, so these are the
/// one exception to the package facility taking back what a package's
/// script enabled (`crate::package_units`).
pub const OWN: &[&str] = &[
    "getty@tty1.service",
    "remote-fs.target",
    "systemd-pstore.service",
];

/// A daemon a package ships, and what it can live with (Q-091).
///
/// Every unit this project **writes** carries the baseline. One a package
/// ships is the package's, and stays as it is (§12a) -- so the baseline is laid
/// over it in a drop-in of this project's, which changes not what the daemon
/// does but what it may do once something has talked it into doing something
/// else. What it is granted on top -- the capabilities it keeps, where it
/// writes, the devices it opens -- is a positive grant like a service's, and a
/// baseline directive it cannot live under is lifted by name with the reason,
/// like §15.6's exceptions: all of it written into the drop-in, a line each.
#[derive(Debug, Clone, Copy)]
pub struct Daemon<'a> {
    /// The unit, as its package named it: `unbound.service`.
    pub unit: &'a str,
    /// Why it runs, and why each grant below: a line each, in the drop-in.
    pub because: &'a [&'a str],
    /// The socket families it opens: `AF_UNIX`, `AF_INET`, `AF_NETLINK` …
    pub families: &'a [&'a str],
    /// What it keeps of root's power, and nothing else.
    pub capabilities: &'a [Capability],
    /// Where it writes, beside what systemd makes for it.
    pub writes: &'a [&'a str],
    /// The directory under `/run` systemd makes for it, if it has one: kept
    /// when the daemon stops, as the directory it made itself would be, so
    /// that a restart finds what it left there.
    pub runtime: Option<&'a str>,
    /// The directory under `/var/lib` systemd makes for it and gives its
    /// account, if it has one: where it keeps what outlives a restart -- and,
    /// where a pool's dataset is mounted there, a boot.
    pub state: Option<&'a str>,
    /// The mode its package gives the directory its unit names in
    /// `ConfigurationDirectory=`, where that is not systemd's 0755: told to
    /// systemd, which otherwise says at every start that the two differ, and
    /// leaves the package's as it is.
    pub configuration_mode: Option<u32>,
    /// The mask the files it makes are made under, in place of the
    /// baseline's 0077, where that keeps them from a reader it has: the
    /// reader named in [`Daemon::because`].
    pub umask: Option<u32>,
    /// The devices it opens, as `DeviceAllow=` takes them; none at all is
    /// `PrivateDevices`, which is the usual answer.
    pub devices: &'a [&'a str],
    /// System calls beyond `@system-service` it makes, by group: `@clock`.
    pub system_calls: &'a [&'a str],
    /// Baseline directives it cannot live under, each with why.
    pub lifted: &'a [(&'a str, &'a str)],
}

/// What in a daemon's description a drop-in cannot say as it was given, if
/// anything: [`unsayable`]'s counterpart for [`harden`].
fn unsayable_daemon(daemon: &Daemon<'_>) -> Option<String> {
    if !daemon.unit.ends_with(".service")
        || !daemon
            .unit
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.@".contains(&b))
    {
        return Some("not a service's name".to_owned());
    }
    if let Some(line) = daemon
        .because
        .iter()
        .chain(daemon.lifted.iter().map(|(_, why)| why))
        .find(|line| line.chars().any(char::is_control))
    {
        return Some(format!("{line:?} is not one line"));
    }
    // A list of paths is split at whitespace and resolves no escapes.
    if let Some(path) = daemon.writes.iter().find(|path| {
        !path.starts_with('/') || path.chars().any(|c| c.is_whitespace() || c.is_control())
    }) {
        return Some(format!("{path:?} is not a path a unit can list"));
    }
    if let Some(device) = daemon
        .devices
        .iter()
        .find(|device| device.chars().any(char::is_control) || device.split(' ').count() != 2)
    {
        return Some(format!("{device:?} is not a device and its access"));
    }
    if let Some((directive, _)) = daemon
        .lifted
        .iter()
        .find(|(directive, _)| !BASELINE.iter().any(|(baseline, _)| baseline == directive))
    {
        return Some(format!("{directive} is not the baseline's to lift"));
    }
    // A directory systemd makes is one name under its parent.
    if let Some(name) = daemon.runtime.iter().chain(&daemon.state).find(|name| {
        name.is_empty()
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
    }) {
        return Some(format!("{name:?} is not a directory's name"));
    }
    if let Some(mode) = daemon.configuration_mode.filter(|mode| *mode > 0o7777) {
        return Some(format!("{mode:o} is not a directory's mode"));
    }
    if let Some(mask) = daemon.umask.filter(|mask| *mask > 0o777) {
        return Some(format!("{mask:o} is not a mask of a file's mode"));
    }
    if daemon.umask.is_some() && daemon.lifted.iter().any(|(lifted, _)| *lifted == "UMask") {
        return Some("UMask is both lifted and given".to_owned());
    }
    None
}

/// Lay the baseline over a daemon a package ships, in a drop-in.
///
/// Every list it writes starts with an empty assignment: systemd merges a
/// drop-in's list with the unit's -- the capability sets by union -- so
/// without the reset a package's wider grant would survive under this one.
///
/// # Errors
///
/// [`Error::Unsupported`] for a unit name that is not one, a reason that is
/// not one line, a path or a device a unit cannot list, a mode no directory
/// has, a mask no mode has or one `UMask` also lifted, or a lift of a
/// directive the baseline does not have; [`Error::Tree`],
/// naming the drop-in.
pub fn harden(rootfs: &mut Rootfs, daemon: &Daemon<'_>) -> Result<(), Error> {
    if let Some(problem) = unsayable_daemon(daemon) {
        return Err(Error::Unsupported {
            module: ID,
            problem: format!("the hardening of {}: {problem}", daemon.unit),
        });
    }

    let mut out = String::from("[Service]\n");
    for line in daemon.because {
        let _ = writeln!(out, "# {line}");
    }
    let _ = writeln!(
        out,
        "#\n# The unit is not atomos's -- a package's, or a generator's; this is the baseline\n\
         # every unit of atomos's carries (§12), and what this daemon is granted on top of it."
    );
    for (directive, value) in BASELINE {
        if daemon.lifted.iter().any(|(lifted, _)| lifted == directive) {
            continue;
        }
        if let (&"UMask", Some(mask)) = (directive, daemon.umask) {
            let _ = writeln!(out, "UMask={mask:04o}");
            continue;
        }
        // The baseline's lists, reset like every other: the first system
        // call filter systemd reads decides whether the list allows or denies,
        // and a package's deny list read first would turn the baseline's
        // allow list into calls taken back out of it.
        if matches!(*directive, "SystemCallFilter" | "SystemCallArchitectures") {
            let _ = writeln!(out, "{directive}=");
        }
        let _ = writeln!(out, "{directive}={value}");
    }
    for group in daemon.system_calls {
        let _ = writeln!(out, "SystemCallFilter={group}");
    }
    let _ = writeln!(out, "RestrictAddressFamilies=");
    let _ = writeln!(out, "RestrictAddressFamilies={}", daemon.families.join(" "));
    let mut capabilities = daemon.capabilities.to_vec();
    capabilities.sort_unstable();
    capabilities.dedup();
    let kept: Vec<&str> = capabilities.iter().map(|c| c.directive()).collect();
    let _ = writeln!(out, "CapabilityBoundingSet=");
    let _ = writeln!(out, "CapabilityBoundingSet={}", kept.join(" "));
    let _ = writeln!(out, "ReadWritePaths=");
    if !daemon.writes.is_empty() {
        let _ = writeln!(out, "ReadWritePaths={}", daemon.writes.join(" "));
    }
    // Under the baseline's closed policy.
    let _ = writeln!(out, "DeviceAllow=");
    if daemon.devices.is_empty() {
        // Nothing a daemon of a package's touches is a device of the machine's.
        let _ = writeln!(out, "PrivateDevices=yes");
    }
    for device in daemon.devices {
        let _ = writeln!(out, "DeviceAllow={device}");
    }
    if let Some(runtime) = daemon.runtime {
        let _ = writeln!(out, "RuntimeDirectory={runtime}");
        let _ = writeln!(out, "RuntimeDirectoryPreserve=yes");
    }
    if let Some(state) = daemon.state {
        let _ = writeln!(out, "StateDirectory={state}");
    }
    if let Some(mode) = daemon.configuration_mode {
        let _ = writeln!(out, "ConfigurationDirectoryMode={mode:04o}");
    }
    for (directive, why) in daemon.lifted {
        let _ = writeln!(
            out,
            "# Lifted from the baseline: {directive}, because {why}."
        );
    }

    systemfile::install(
        rootfs,
        &SystemFile {
            path: format!("{DIRECTORY}/{}.d/90-atomos-hardening.conf", daemon.unit),
            contents: out,
            because: format!("the hardening of {} (Q-091)", daemon.unit),
        },
    )
}

/// A refusal from the tree, as this module says it: with what it was doing,
/// which names the unit.
fn doing(what: String) -> impl FnOnce(atomos_modulekit::rootfs::Error) -> Error {
    move |source| Error::tree(ID, what, source)
}

/// Enable a unit the image already has.
///
/// For the services that come with a package: the unit is the package's and
/// nothing here writes it, but whether it starts is this project's business.
/// Debian leaves that to a preset that runs when the package is installed;
/// an image built rather than installed decides it here, where it is visible.
///
/// # Errors
///
/// [`Error::Tree`] naming the link.
pub fn enable(rootfs: &mut Rootfs, unit: &str, target: &str) -> Result<(), Error> {
    // Absolute, unlike the link to a unit we wrote ourselves: this one points
    // out of `/etc` into what the package installed, and the two halves are
    // not in the same directory to be relative about.
    let link = format!("{DIRECTORY}/{target}.wants/{unit}");
    rootfs
        .link(&link, &format!("{PACKAGED}/{unit}"))
        .map_err(doing(format!("enabling {unit} for {target}")))
}

/// Give a unit the image already has another name it is started by: an
/// alias, as a unit's `Alias=` asks `systemctl enable` for -- above all the
/// name the bus starts a service by, `dbus-org.freedesktop.nm-dispatcher.service`.
///
/// For the services that come with a package, like [`enable`]: the package
/// facility takes back the alias a package's script made, and a module that
/// runs the service makes it itself (Q-398).
///
/// # Errors
///
/// [`Error::Tree`] naming the alias.
pub fn alias(rootfs: &mut Rootfs, unit: &str, alias: &str) -> Result<(), Error> {
    rootfs
        .link(
            &format!("{DIRECTORY}/{alias}"),
            &format!("{PACKAGED}/{unit}"),
        )
        .map_err(doing(format!("naming {unit} {alias}")))
}

/// Stop a unit the image already has from starting.
///
/// The other half of [`enable`], and for the same reason: Debian's own presets
/// enable a great deal that a machine built rather than installed has no use
/// for, and an image should start what its configuration asks for and nothing
/// else. What `systemctl disable` does is remove the link, and so does this.
///
/// Answers whether there was one, because a caller that undoes somebody else's
/// decision is usually worth a word in the build log — and because a unit that
/// was never enabled is not an error.
///
/// # Errors
///
/// [`Error::Tree`] naming the link.
pub fn disable(rootfs: &mut Rootfs, unit: &str, target: &str) -> Result<bool, Error> {
    let link = format!("{DIRECTORY}/{target}.wants/{unit}");
    if !rootfs.exists(&link) {
        return Ok(false);
    }
    take_back(rootfs, &link, format!("disabling {unit} for {target}")).map(|()| true)
}

/// Take back one link that enables a unit, in whichever target's directory
/// it is: what `systemctl disable` removes, for a caller that found the link
/// itself -- one an install made, say. `doing_what` says what for.
///
/// # Errors
///
/// [`Error::Tree`] saying what it was doing.
pub fn take_back(rootfs: &mut Rootfs, link: &str, doing_what: String) -> Result<(), Error> {
    rootfs.remove(link).map(|_| ()).map_err(doing(doing_what))
}

/// What a unit the image already has asks before it starts, said over again
/// by this image.
///
/// A drop-in can add a condition but cannot take one away, except by
/// resetting the lot: an empty `Condition…=` line clears every condition the
/// unit had, of every kind. So a caller states the whole set the unit is to
/// ask from then on, and the reset is written for it -- a condition the package
/// had and the caller did not repeat is gone because the caller left it out,
/// never because of which kind happened to be reset.
#[derive(Debug, Clone, Copy)]
pub struct Conditions<'a> {
    /// The unit, as its package named it: `sshd-keygen.service`.
    pub unit: &'a str,
    /// Why, written into the drop-in above the conditions, a line each.
    pub because: &'a [&'a str],
    /// Every condition the unit asks once the drop-in is read:
    /// `("ConditionPathExists", "!/etc/ssh/ssh_host_ed25519_key")`.
    pub asked: &'a [(&'a str, &'a str)],
}

/// Lay [`Conditions`] over a unit the image already has, in a drop-in of this
/// project's own.
///
/// # Errors
///
/// [`Error::Unsupported`] for a unit name that is not one, a directive that
/// is not a condition, and a value or a reason a unit file cannot hold as it
/// was given; [`Error::Tree`], naming the drop-in.
pub fn condition(rootfs: &mut Rootfs, conditions: &Conditions<'_>) -> Result<(), Error> {
    let Conditions {
        unit,
        because,
        asked,
    } = *conditions;
    let refused = |problem: String| Error::Unsupported {
        module: ID,
        problem: format!("the conditions of {unit}: {problem}"),
    };
    // The name becomes a directory: a unit's characters and its type, nothing
    // that leaves the directory it is put in.
    if !unit.contains('.')
        || unit.starts_with('.')
        || !unit
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b":-_.@\\".contains(&b))
    {
        return Err(refused("not a unit's name".to_owned()));
    }
    if let Some(line) = because
        .iter()
        .find(|line| line.chars().any(char::is_control))
    {
        return Err(refused(format!("{line:?} is not one line")));
    }

    let mut out = String::from("[Unit]\n");
    for line in because {
        let _ = writeln!(out, "#{}{line}", if line.is_empty() { "" } else { " " });
    }
    out.push_str(
        "#\n\
         # An empty condition resets every condition the unit had, of every kind;\n\
         # each one it is to ask is written again after it.\n\
         ConditionPathExists=\n",
    );
    for (directive, value) in asked {
        if !is_condition(directive) {
            return Err(refused(format!("{directive} is not a condition")));
        }
        if !sayable_value(value) {
            return Err(refused(format!(
                "{directive}={value:?} cannot be written as it is"
            )));
        }
        let _ = writeln!(out, "{directive}={}", value.replace('%', "%%"));
    }

    systemfile::install(
        rootfs,
        &SystemFile {
            path: format!("{DIRECTORY}/{unit}.d/10-atomos.conf"),
            contents: out,
            because: format!("the conditions of {unit}"),
        },
    )
}

/// What this image changes of a unit a package ships, beside its conditions
/// ([`Conditions`]): what systemd calls it, what it starts after, the command
/// it runs, what runs once that has, and the credentials systemd gives it as
/// it starts — in a drop-in of this project's own, the package's unit as it
/// was shipped (§12a).
///
/// A closed set of directives rather than lines a caller writes: the words of
/// a command are escaped as a service's are, and nothing here can lift the
/// unit's confinement — that is [`harden`]'s, which only adds to it.
#[derive(Debug, Clone, Copy)]
pub struct Changed<'a> {
    /// The unit, as its package named it: `sshd-keygen.service`.
    pub unit: &'a str,
    /// The drop-in, without `.conf`: `20-atomos-ed25519`. Read after the
    /// conditions' `10-atomos` and before the hardening's `90-atomos-hardening`.
    pub name: &'a str,
    /// Why, written into the drop-in, a line each.
    pub because: &'a [&'a str],
    /// What systemd says the unit is, on the console and in the journal, in
    /// place of the package's words.
    pub description: Option<&'a str>,
    /// Units it cannot run without: started with it, and when one of them
    /// fails to start or is stopped, it is not started or is stopped too --
    /// which takes `after` naming them as well, or the two start side by side.
    pub requires: &'a [&'a str],
    /// Units it starts after, beside the package's.
    pub after: &'a [&'a str],
    /// The command that replaces the package's, word by word: the program by
    /// its absolute path. Empty keeps the package's.
    pub start: &'a [&'a str],
    /// What runs once the command has, in order, each word by word.
    pub then: &'a [&'a [&'a str]],
    /// What systemd reads into the unit's own credential directory as it
    /// starts it: the credential's name, and where it is read from — a file,
    /// or a socket that answers with it.
    pub credentials: &'a [(&'a str, &'a str)],
    /// What its processes find in their environment beside what systemd sets
    /// for them: a variable's name, and its value -- one word, never a
    /// secret, which a credential is for.
    pub environment: &'a [(&'a str, &'a str)],
    /// The groups its processes are in beside their account's own, by name:
    /// a socket another daemon opens to its group alone, which this one
    /// speaks to -- Kea's names to Unbound's control socket.
    pub groups: &'a [&'a str],
}

/// Whether `unit` is a unit's name as systemd spells one.
fn unit_name(unit: &str) -> bool {
    unit.contains('.')
        && !unit.starts_with('.')
        && unit
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b":-_.@\\".contains(&b))
}

/// What a drop-in of this project's over `unit` cannot say as it was given:
/// the unit's name, the drop-in's, and the lines said about it, each one
/// line.
fn unsayable_drop_in<'a>(
    unit: &str,
    name: &str,
    lines: impl IntoIterator<Item = &'a &'a str>,
) -> Option<String> {
    if !unit_name(unit) {
        return Some("not a unit's name".to_owned());
    }
    if name.is_empty()
        || !name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Some(format!(
            "{name:?} is not a drop-in's name: lower-case letters, digits and `-`"
        ));
    }
    lines
        .into_iter()
        .find(|line| line.chars().any(char::is_control) || line.ends_with('\\'))
        .map(|line| format!("{line:?} is not one line"))
}

/// What a [`Changed`] cannot say as it was given, if anything.
fn unsayable_change(changed: &Changed<'_>) -> Option<String> {
    if let Some(problem) = unsayable_drop_in(
        changed.unit,
        changed.name,
        changed.because.iter().chain(changed.description.iter()),
    ) {
        return Some(problem);
    }
    if let Some(unit) = changed
        .requires
        .iter()
        .chain(changed.after)
        .find(|unit| !unit_name(unit))
    {
        return Some(format!("{unit:?} is not a unit's name"));
    }
    let commands = std::iter::once(changed.start)
        .filter(|start| !start.is_empty())
        .chain(changed.then.iter().copied());
    for command in commands {
        match command.first() {
            Some(program) if program.starts_with('/') => {}
            _ => return Some(format!("{command:?} does not name its program by its path")),
        }
        if let Some(word) = command.iter().find(|word| word.contains('\0')) {
            return Some(format!(
                "the command word {word:?} holds a NUL byte, where a program's argument ends"
            ));
        }
    }
    if let Some((name, value)) = changed.environment.iter().find(|(name, value)| {
        !variable_name(name)
            || value.is_empty()
            || value
                .chars()
                .any(|c| c.is_whitespace() || c.is_control() || "\"'\\$%".contains(c))
    }) {
        return Some(format!(
            "the environment's {name:?}={value:?} cannot be written: a name of letters, digits \
             and underscores, and a value of one word without quotes, a backslash, `$` or `%`"
        ));
    }
    if let Some(group) = changed.groups.iter().find(|group| !group_name(group)) {
        return Some(format!(
            "the group {group:?} is not a group's name: a lower-case letter or `_` first, then \
             lower-case letters, digits, `_` and `-`"
        ));
    }
    unloadable(changed.credentials.iter().copied())
}

/// Whether `name` is a group's name as Debian's `adduser` makes one.
fn group_name(name: &str) -> bool {
    name.chars()
        .next()
        .is_some_and(|first| first.is_ascii_lowercase() || first == '_')
        && name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-')
}

/// Whether `name` is a variable's name a unit's `Environment=` can set.
fn variable_name(name: &str) -> bool {
    name.chars()
        .next()
        .is_some_and(|first| first.is_ascii_alphabetic() || first == '_')
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// What a `LoadCredential=` line cannot say, of the credentials given: a
/// credential's name is printable without a slash or a colon, and it is read
/// from an absolute path.
fn unloadable<'a>(mut credentials: impl Iterator<Item = (&'a str, &'a str)>) -> Option<String> {
    let (name, source) = credentials.find(|(name, source)| {
        name.is_empty()
            || *name == "."
            || *name == ".."
            || !name
                .bytes()
                .all(|b| b.is_ascii_graphic() && b != b'/' && b != b':')
            || !source.starts_with('/')
            || source.chars().any(|c| c.is_whitespace() || c.is_control())
    })?;
    Some(format!(
        "the credential {name:?} from {source:?} cannot be written: a credential's name is \
         printable without a slash or a colon, and it is read from an absolute path"
    ))
}

/// Lay a [`Changed`] over a unit the image already has, in a drop-in of this
/// project's own.
///
/// A command is replaced by resetting the package's first: an empty
/// `ExecStart=` and then this one, since a drop-in's commands are otherwise
/// added to the unit's.
///
/// # Errors
///
/// [`Error::Unsupported`] for a unit or drop-in name that is not one, a line
/// that is not one line, a program not named by its path, a word holding a
/// NUL byte, or a credential that cannot be written; [`Error::Tree`], naming
/// the drop-in.
pub fn change(rootfs: &mut Rootfs, changed: &Changed<'_>) -> Result<(), Error> {
    if let Some(problem) = unsayable_change(changed) {
        return Err(Error::Unsupported {
            module: ID,
            problem: format!("the change of {}: {problem}", changed.unit),
        });
    }
    let command = |argv: &[&str]| {
        command_line(
            &argv
                .iter()
                .map(|word| (*word).to_owned())
                .collect::<Vec<_>>(),
        )
    };

    let mut out = String::new();
    for line in changed.because {
        let _ = writeln!(out, "#{}{line}", if line.is_empty() { "" } else { " " });
    }
    if changed.description.is_some() || !changed.requires.is_empty() || !changed.after.is_empty() {
        out.push_str("[Unit]\n");
        if let Some(description) = changed.description {
            let _ = writeln!(out, "Description={}", description.replace('%', "%%"));
        }
        if !changed.requires.is_empty() {
            let _ = writeln!(out, "Requires={}", changed.requires.join(" "));
        }
        if !changed.after.is_empty() {
            let _ = writeln!(out, "After={}", changed.after.join(" "));
        }
    }
    if !changed.start.is_empty()
        || !changed.then.is_empty()
        || !changed.credentials.is_empty()
        || !changed.environment.is_empty()
        || !changed.groups.is_empty()
    {
        out.push_str("[Service]\n");
        if !changed.start.is_empty() {
            out.push_str("ExecStart=\n");
            let _ = writeln!(out, "ExecStart={}", command(changed.start));
        }
        for then in changed.then {
            let _ = writeln!(out, "ExecStartPost={}", command(then));
        }
        for (name, source) in changed.credentials {
            let _ = writeln!(out, "LoadCredential={name}:{}", source.replace('%', "%%"));
        }
        for (name, value) in changed.environment {
            let _ = writeln!(out, "Environment={name}={value}");
        }
        if !changed.groups.is_empty() {
            let _ = writeln!(out, "SupplementaryGroups={}", changed.groups.join(" "));
        }
    }

    systemfile::install(
        rootfs,
        &SystemFile {
            path: format!("{DIRECTORY}/{}.d/{}.conf", changed.unit, changed.name),
            contents: out,
            because: format!("what this image changes of {}", changed.unit),
        },
    )
}

/// What everything in a slice or a scope may hold together, laid over it in
/// a drop-in of this project's own (Q-229).
///
/// Shares of the memory the machine has, as systemd reads `25%`: an image is
/// built before anybody knows the machine it will run on.
#[derive(Debug, Clone, Copy)]
pub struct Bounded<'a> {
    /// The slice, `user.slice`, or the scope -- by its name's start for every
    /// scope that starts so, `session-.scope`.
    pub unit: &'a str,
    /// The drop-in, without `.conf`: `20-atomos-logins`.
    pub name: &'a str,
    /// Why, written into the drop-in, a line each.
    pub because: &'a [&'a str],
    /// The most of the machine's memory everything in it may hold, a whole
    /// percentage of it: what its processes have, and what they wrote to a
    /// file in memory.
    pub memory: u8,
    /// Whether any of that may go to swap. Swap in memory is memory too --
    /// compressed, but no smaller when what was written does not compress --
    /// and the kernel counts none of it as the unit's (Q-229).
    pub swaps: bool,
}

/// Lay a [`Bounded`] over a slice or a scope.
///
/// # Errors
///
/// [`Error::Unsupported`] for a unit or drop-in name that is not one, a unit
/// that is neither a slice nor a scope, a line that is not one line, or a
/// share of memory that is none or more than all of it; [`Error::Tree`],
/// naming the drop-in.
pub fn bound(rootfs: &mut Rootfs, bounded: &Bounded<'_>) -> Result<(), Error> {
    // The unit's kind as systemd reads it, after its last dot, which is
    // spelled one way only; its section is named for it.
    let section = match bounded.unit.rsplit_once('.').map(|(_, kind)| kind) {
        Some("slice") => Some("Slice"),
        Some("scope") => Some("Scope"),
        _ => None,
    };
    let problem = unsayable_drop_in(bounded.unit, bounded.name, bounded.because)
        .or_else(|| {
            section
                .is_none()
                .then(|| "neither a slice nor a scope".to_owned())
        })
        .or_else(|| {
            (!(1..=100).contains(&bounded.memory)).then(|| {
                format!(
                    "{}% is not a share of memory anything can run in",
                    bounded.memory
                )
            })
        });
    let (Some(section), None) = (section, problem.as_ref()) else {
        return Err(Error::Unsupported {
            module: ID,
            problem: format!(
                "the bounds of {}: {}",
                bounded.unit,
                problem.unwrap_or_default()
            ),
        });
    };
    let mut out = String::new();
    for line in bounded.because {
        let _ = writeln!(out, "#{}{line}", if line.is_empty() { "" } else { " " });
    }
    let _ = writeln!(out, "[{section}]\nMemoryMax={}%", bounded.memory);
    if !bounded.swaps {
        out.push_str("MemorySwapMax=0\n");
    }
    systemfile::install(
        rootfs,
        &SystemFile {
            path: format!("{DIRECTORY}/{}.d/{}.conf", bounded.unit, bounded.name),
            contents: out,
            because: format!("what everything in {} may hold together", bounded.unit),
        },
    )
}

/// Write a service's unit and enable it.
///
/// Enabling is a symbolic link into the target's `.wants` directory, which is
/// exactly what `systemctl enable` makes. Running `systemctl` would be running
/// a program on a build path, and there is no machine to run it on anyway.
///
/// # Errors
///
/// [`Error::Unsupported`] for what a unit file cannot say so that systemd
/// reads it as it was given; for root with a socket; and for a user of the
/// moment that would leave something behind it -- one that reaches ZFS or
/// may write a path beside its own directories and does not say why it
/// leaves nothing there, or runs a command that makes a pool or a dataset;
/// and [`Error::Tree`], naming the unit.
pub fn install(rootfs: &mut Rootfs, service: &Service) -> Result<(), Error> {
    if let Some(problem) = unsayable(service).or_else(|| left_behind(rootfs, service)) {
        return Err(Error::Unsupported {
            module: ID,
            problem: format!("the {} service: {problem}", service.name),
        });
    }
    let file = format!("{}.service", service.name);

    systemfile::install(
        rootfs,
        &SystemFile {
            path: format!("{DIRECTORY}/{file}"),
            contents: render(service),
            because: format!("the {} service", service.name),
        },
    )?;

    for target in &service.wanted_by {
        // A relative link, so it still points at the unit when the tree is
        // mounted somewhere other than `/`, which during a build it always is.
        let link = format!("{DIRECTORY}/{target}.wants/{file}");
        rootfs
            .link(&link, &format!("../{file}"))
            .map_err(doing(format!("enabling {file} for {target}")))?;
    }
    Ok(())
}

/// A timer that starts a service of atomos's own now and then: a `.timer`
/// unit beside the service's, enabled for `timers.target`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Timer<'a> {
    /// The service it starts, without `.service`; the timer has its name.
    pub service: &'a str,
    /// What it is for, one line.
    pub description: &'a str,
    /// When, as `OnCalendar=` says it: `monthly`, `daily`.
    pub calendar: &'a str,
    /// How far each start is put off at random, as systemd says a time span:
    /// so that a fleet started at once does not do it at once.
    pub spread: &'a str,
}

/// Write a timer for a service, and enable it for `timers.target`.
///
/// Persistent, so that a start missed while the machine was off is made up
/// as it boots -- where systemd's record of the last one outlives a boot,
/// which on atomos it does not yet (Q-293); with no record, a timer waits
/// for its date.
///
/// # Errors
///
/// [`Error::Unsupported`] for a part that is not one line, or nothing;
/// [`Error::Tree`], naming the unit.
pub fn timer(rootfs: &mut Rootfs, timer: &Timer<'_>) -> Result<(), Error> {
    if let Some(part) = [
        timer.service,
        timer.description,
        timer.calendar,
        timer.spread,
    ]
    .into_iter()
    .find(|part| part.trim().is_empty() || part.contains(char::is_control) || part.contains('%'))
    {
        return Err(Error::Unsupported {
            module: ID,
            problem: format!(
                "the timer of {}: {part:?} is not one line a unit says as it is",
                timer.service
            ),
        });
    }
    let name = format!("{}.timer", timer.service);
    systemfile::install(
        rootfs,
        &SystemFile {
            path: format!("{DIRECTORY}/{name}"),
            contents: format!(
                "[Unit]\n\
                 Description={}\n\
                 \n\
                 [Timer]\n\
                 OnCalendar={}\n\
                 RandomizedDelaySec={}\n\
                 Persistent=yes\n\
                 Unit={}.service\n\
                 \n\
                 [Install]\n\
                 WantedBy=timers.target\n",
                timer.description, timer.calendar, timer.spread, timer.service
            ),
            because: format!("when {} runs", timer.service),
        },
    )?;
    rootfs
        .link(
            &format!("{DIRECTORY}/timers.target.wants/{name}"),
            &format!("../{name}"),
        )
        .map_err(doing(format!("enabling {name}")))
}

/// The module, for the registry.
///
/// Contributes no steps of its own for the same reason `system-file` does not:
/// the configuration reaches it through the modules that describe services,
/// not directly.
#[derive(Debug)]
pub struct SystemdUnit;

impl Module for SystemdUnit {
    fn id(&self) -> &'static str {
        ID
    }

    fn cache_epoch(&self) -> u64 {
        crate::epochs::of(ID)
    }

    fn installs_packages(&self) -> bool {
        crate::epochs::installs(ID)
    }

    fn after(&self) -> &'static [&'static str] {
        &[systemfile::ID]
    }

    /// systemd's own, which every image keeps as systemd's script enables
    /// them: [`OWN`].
    fn package_units(&self) -> &'static [&'static str] {
        OWN
    }

    fn steps(&self, _: &Config, _: &Generated) -> Result<Vec<Step>, Error> {
        Ok(Vec::new())
    }

    fn run(&self, step: &Step, _: &mut Build<'_>) -> Result<(), Error> {
        Err(Error::Unsupported {
            module: ID,
            problem: format!(
                "a step arrived -- {:?} -- and this module contributes none. Modules that \
                 describe services reach it through `systemd::install`",
                step.summary
            ),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::BASELINE;

    #[test]
    fn what_the_claims_ask_systemd_is_the_baseline_this_writes() {
        // The claim on the machine reads the baseline back through `systemctl
        // show`; it lives with the configuration, which cannot see this list,
        // so the two are held together here. Everything but the system call
        // filter, whose expansion systemd decides.
        // `PrivateTmp=` is shown as a yes or a no, and the word it was
        // written with as `PrivateTmpEx=`.
        let written: Vec<(&str, &str)> = BASELINE
            .iter()
            .copied()
            .filter(|(directive, _)| {
                !directive.starts_with("SystemCall") || *directive == "SystemCallArchitectures"
            })
            .map(|(directive, value)| match directive {
                "PrivateTmp" => ("PrivateTmpEx", value),
                _ => (directive, value),
            })
            .collect();
        let mut claimed = atomos_config::expectations::BASELINE_AS_SYSTEMD_SHOWS.to_vec();
        let mut written_sorted = written.clone();
        claimed.sort_unstable();
        written_sorted.sort_unstable();
        assert_eq!(claimed, written_sorted);
    }

    #[test]
    fn the_updater_s_root_services_are_confined_by_this_baseline_and_no_capability() {
        // The build writes the updater's units itself -- the writer is
        // root's, which this module offers none of -- with this baseline in
        // its own words: held to it here, line by line, so that a directive
        // added to one is added to both.
        let mut baseline: Vec<String> = BASELINE
            .iter()
            .map(|(directive, value)| format!("{directive}={value}"))
            .collect();
        baseline.insert(0, "CapabilityBoundingSet=".to_owned());
        let confined: Vec<&str> = atomos_engine::build::UPDATE_CONFINED.lines().collect();
        assert_eq!(confined, baseline);
    }
}
