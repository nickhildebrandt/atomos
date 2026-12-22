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
//! [§5a]: ../../../../CONTRIBUTING.md
//! [§5b]: ../../../../CONTRIBUTING.md
//! [§12]: ../../../../CONTRIBUTING.md

mod mounts;
pub mod person;
mod sealing;

mod escaping;
mod sayable;
// A package's services of a person's, confined by a drop-in.
mod user_daemon;

use std::collections::BTreeMap;
use std::fmt::Write as _;

use atomos_config::accounts::LEAVES_NOTHING;
use atomos_config::expectations::HARDENING_DROP_IN;
use atomos_config::schema::Config;
use atomos_modulekit::build::Build;
use atomos_modulekit::effects::Place;
use atomos_modulekit::material::Generated;
use atomos_modulekit::module::{Error, Module};
use atomos_modulekit::rootfs::Rootfs;
use atomos_modulekit::step::Step;

use crate::systemfile::{self, SystemFile};
use escaping::{command_line, listed, quoted};
use sayable::{is_condition, left_behind, sayable_value, unsayable};

pub(crate) use mounts::written_at_boot;
pub use mounts::{Dataset, Held, Mount, bpf, dataset, held, in_memory, mount};
pub use sealing::{TPM_GROUP, TPM_STACK, hold_the_pcr_barrier};
pub use user_daemon::{UserDaemon, harden_user};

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
    /// What a reload runs (`ExecReload=`), word by word, as the service
    /// does; empty where it has none.
    pub reload: Vec<String>,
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
    /// How long it may go without telling systemd it is alive
    /// (`WatchdogSec=`), as systemd reads a span: past it, systemd takes it
    /// for hung, kills it and starts it again as [`Service::restart`] says.
    /// For a [`Kind::Notify`] service alone, which says it is alive over the
    /// same socket it says it is ready on.
    pub watchdog: Option<String>,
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
    /// The names among [`Self::credentials`] it starts without: each given
    /// empty where its source does not answer (`SetCredential=` with
    /// nothing, which systemd takes as the default of a credential it cannot
    /// load) -- for a service whose own start decides what it does without
    /// them, rather than one systemd does not start.
    pub optional_credentials: Vec<String>,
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
    /// a remote sends can never mount anything (Q-454).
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
    /// in review. A path another service makes, which may not be there yet
    /// as this one starts, is written with systemd's `-` before it: left
    /// out where it is not there, where systemd would refuse to start.
    pub writable: Vec<String>,
    /// Paths it reads that it cannot start without: a path missing is a unit
    /// that does not start and says why, rather than a service that answers
    /// with nothing. Read-only, as everything outside its own directories is
    /// under `ProtectSystem=strict`.
    pub readable: Vec<String>,
    /// Paths it may not reach at all, though the baseline would let it read
    /// them (`InaccessiblePaths=`, each where it is): another service's
    /// configuration and runtime, which it has no business with.
    pub hidden: Vec<String>,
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
    /// Units whose stop and restart it follows (`PartOf=`): stopped when one
    /// is stopped, started again when one is -- and nothing else of theirs,
    /// neither their start nor their failure.
    pub part_of: Vec<String>,
    /// Units whose reload it follows (`ReloadPropagatedFrom=`): reloaded,
    /// by [`Service::reload`], each time one of them is, while it runs.
    pub reloaded_with: Vec<String>,
    /// Paths whose filesystems it cannot run without: it starts once what is
    /// mounted there is, and not on the layer underneath. A state directory
    /// kept on a dataset is the case (Q-093).
    pub mounts: Vec<String>,
    /// What systemd asks before it starts it, each a condition's directive
    /// and its value: `("ConditionVirtualization", Literal("kvm"))`. One
    /// that does not hold skips the start, which is no failure.
    pub conditions: Vec<(String, Checked)>,
    /// Where what it says on its standard error goes: the journal, or the
    /// machine's console as well -- for a word that has to leave the machine
    /// as it is said, where somebody at the console, or the host of a
    /// virtual machine that keeps its console's log, reads it. A service
    /// that halts the machine says its reason there in any case.
    pub standard_error: Output,
    /// The one case, if any, in which this unit cannot run under the
    /// baseline. A closed list, decided here rather than by the caller.
    pub exception: Option<Exception>,
    /// A login session on a console of the machine's, for a service that
    /// puts something on its screen.
    pub session: Option<Session>,
    /// The socket systemd listens on for it, for a service its first
    /// connection starts: a `.socket` unit of the service's name written
    /// beside it and enabled for `sockets.target`, the socket handed to the
    /// one process as its standard input (`StandardInput=socket`,
    /// `Accept=no`) -- so that no descriptor's number is taken on trust.
    pub listening: Option<Listening>,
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
    /// What its succeeding does to the machine.
    pub succeeding: Succeeding,
    /// Whether it mounts a filesystem ([`Mounting`]).
    pub mounting: Mounting,
}

/// Whether a service mounts a filesystem.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mounting {
    /// It mounts nothing.
    Never,
    /// In a mount namespace of its own (`PrivateMounts=yes`), so that nothing
    /// it mounts is the machine's, with `@mount` added to the calls the
    /// baseline allows: for a check that reads a snapshot whole (Q-454),
    /// root's alone: a service of any other account that mounts is refused
    /// as it is installed.
    OwnNamespace,
}

/// What a service succeeding does to the machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Succeeding {
    /// Nothing: it is done.
    Said,
    /// The machine starts again (`SuccessAction=reboot`): for what is put in
    /// place only as the machine starts, once what it needs is ready -- a
    /// restore (Q-300). Only a unit with no command of its own that decides
    /// whether it runs: `ExecCondition=` would end it in success, a condition
    /// of systemd's does not start it at all.
    Restarts,
}

/// Where what a service says goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Output {
    /// The journal: systemd's own default.
    Journal,
    /// The journal, and the machine's console (`journal+console`).
    JournalAndConsole,
}

/// What a condition of a service's checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Checked {
    /// A value, as it is: a `%` in it is no specifier.
    Literal(String),
    /// A path that holds the ID of the machine the unit runs on, which
    /// systemd puts in as it loads the unit (`%m`): what comes before the
    /// ID, and what after it -- the same ID `/etc/machine-id` holds.
    AroundMachineId(String, String),
}

impl Checked {
    /// As the unit says it: a `%` the value holds doubled, so that systemd
    /// reads it as it is, and the machine's ID as its specifier.
    fn said(&self) -> String {
        match self {
            Self::Literal(value) => value.replace('%', "%%"),
            Self::AroundMachineId(before, after) => format!(
                "{}%m{}",
                before.replace('%', "%%"),
                after.replace('%', "%%")
            ),
        }
    }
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
    /// What makes the journal's sealing key at the machine's first start
    /// (Q-439): journald, which is root, reads it, and nobody else may --
    /// made by a user of the moment it would belong to a uid systemd hands
    /// the next service, which could then seal again whatever an intruder
    /// changed in the journal.
    JournalSealing,
    /// What keeps a machine's SSH host key sealed to its TPM on the ESP --
    /// its directory made, the key opened and sealed (decision 0065): the key
    /// and its sealed copy are root's; `systemd-creds` works as root alone.
    HostKey,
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
            Self::JournalSealing => {
                "makes the journal's sealing key, which journald reads and nobody else may: \
                 root's, never a user's of the moment, whose uid the next service is given"
            }
            Self::HostKey => {
                "keeps the machine's SSH host key sealed to its TPM, on the ESP: the key and its \
                 sealed copy are root's, never a user's of the moment, whose uid the next service \
                 is given"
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
    /// The making of the journal's key pair at the machine's first start
    /// (Q-439, [`atomos_config::schema::journal::SEALING`]). `journalctl
    /// --setup-keys` writes the boot it was made in into the sealing key,
    /// and `sd_id128_get_boot` reads it from
    /// `/proc/sys/kernel/random/boot_id`, which `ProcSubset=pid` hides: so
    /// `ProcSubset` is lifted, and nothing else. Measured: without it no key
    /// is made. It runs once, to its end, holds no socket and is no service
    /// that keeps running; `ProtectKernelTunables` keeps `/proc/sys`
    /// read-only to it.
    JournalSealing,
    /// What loads a packet filter into the kernel and attaches it to the
    /// machine's interfaces (decision 0086): `bpf` is the one call that does
    /// both, and it is in systemd's `@privileged`, never in
    /// `@system-service`. Nothing of the baseline is lifted.
    PacketFilter,
    /// What tells a loaded packet filter, through the one table of it the
    /// file system hands its group, what it is to know -- the clients that
    /// hold a lease (decision 0086): with no capability at all, by the same
    /// `bpf` call, which opens a pinned table and writes it as the table's
    /// file mode allows and nothing else. Nothing of the baseline is lifted.
    PacketFilterTable,
}

impl Exception {
    /// Whether one baseline directive is lifted for this case.
    fn lifts(self, directive: &str) -> bool {
        match self {
            // It compiles while it runs, and it reads what processor and how
            // much memory the machine has, which /proc says beside the
            // processes.
            Self::Browser => matches!(directive, "MemoryDenyWriteExecute" | "ProcSubset"),
            // The boot ID, which /proc/sys says beside the processes.
            Self::JournalSealing => directive == "ProcSubset",
            Self::PacketFilter | Self::PacketFilterTable => false,
        }
    }

    /// System calls beyond the baseline's set this case makes.
    fn calls(self) -> &'static [&'static str] {
        match self {
            // Its sandbox shuts each page's process out of the file system by
            // changing its root to an empty directory.
            Self::Browser => &["chroot"],
            Self::JournalSealing => &[],
            // A program loaded, its maps made and written, and the program
            // attached; or a pinned table opened, read and written: each is
            // a command of the one call.
            Self::PacketFilter | Self::PacketFilterTable => &["bpf"],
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
            Self::JournalSealing => "makes the journal's key pair once, at the machine's first \
                                     start, and therefore has ProcSubset lifted, because \
                                     journalctl --setup-keys reads the boot it is made in from \
                                     /proc/sys/kernel/random/boot_id; it runs to its end, holds \
                                     no socket, and /proc/sys stays read-only to it"
                .to_owned(),
            Self::PacketFilter => "loads the XDP program that drops what the ruleset drops anyway \
                                   before the network stack, and attaches it to the machine's \
                                   interfaces (decision 0086), and therefore makes the bpf \
                                   system call, which @system-service leaves out"
                .to_owned(),
            Self::PacketFilterTable => "tells the XDP program the clients that hold a lease, \
                                        through the one table of it the file system hands its \
                                        group (decision 0086), with no capability, and therefore \
                                        makes the bpf system call, which @system-service leaves \
                                        out"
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
    /// What draws on the screen, and so what of the seat's devices its
    /// `/dev` holds.
    pub screen: Screen,
    /// The person's own bus, which the program serves on or calls: `None`
    /// for one that speaks to none.
    pub bus: Option<PersonBus>,
}

/// The person's session bus in a session's confinement: the socket of the
/// person's bus, under `/run/user/<uid>` -- which `ProtectHome` hides with
/// the rest of the person's runtime directory, its other sockets among
/// them -- bound in read-only at a path of the unit's own, and nothing else
/// of that directory (`BindReadOnlyPaths=`). Left out where the socket is
/// not there as the session starts: the program then runs without the
/// bus, and says so.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersonBus {
    /// The person's user id, whose runtime directory the socket is in.
    pub uid: u32,
    /// Where the program finds it.
    pub at: String,
}

/// What draws on a session's screen.
///
/// logind opens the seat's devices for the session -- a graphics card's
/// primary node and every input device -- and hands each descriptor to the
/// session's controller, which it takes back while another session is in
/// front. What differs is how the program names a device to logind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Screen {
    /// A program that draws in text on the console: what it writes is the
    /// screen, and it opens no device but the console.
    Text,
    /// A compositor that names each device by its node's path -- logind
    /// takes it by the node's numbers, which it reads from the node -- so
    /// the directories of the graphics cards and the input devices are
    /// bound into its `/dev`: Weston, for a kiosk (Q-109).
    NodesBound,
    /// A compositor that reads each device's numbers from `/sys` and takes
    /// it from logind by them alone: nothing of the seat's is in its `/dev`,
    /// so the one descriptor it holds of a card or a keyboard is the one
    /// logind hands over and takes back at a switch -- never one it opened
    /// itself, with the rights a person in front of the seat has to the
    /// nodes: the atomos Desktop's compositor (M12.1).
    NodesFromLogind,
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
    /// Only when it ended saying "again, later" ([`Backoff::status`]), after a
    /// wait that doubles from the first to the last: for a run that found
    /// the world not ready yet -- a network that came up late. Never for a
    /// failure of its own, which stays failed, and never past the run that
    /// says it no longer asks for one: the program counts its retries,
    /// systemd times them.
    Backing(Backoff),
    /// After every failure, for as long as it fails, after a wait that grows
    /// from the first to the last ([`Recovery`]) -- and never given up: no
    /// start limit (`StartLimitIntervalSec=0`). For a daemon a passing fault
    /// -- a packet that crashed it, a socket not there yet -- must not leave
    /// stopped for good, and whose every start is cheap: what the
    /// resilience research's G3 asks of a service that serves.
    Recovering(Recovery),
}

/// The waits before each start of a [`Restart::Recovering`] service, as
/// [`Backoff`]'s grow (`RestartSec=`, `RestartSteps=`,
/// `RestartMaxDelaySec=`, systemd 254).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Recovery {
    /// The wait before the first.
    pub first: &'static str,
    /// In how many steps the wait grows to `last`.
    pub steps: u32,
    /// The longest wait.
    pub last: &'static str,
}

/// How a service that asks to be started again is: the status it says so
/// with, and the waits before each start (`RestartForceExitStatus=`,
/// `RestartSec=`, `RestartSteps=`, `RestartMaxDelaySec=`, systemd 254).
///
/// The waits grow from `first` to `last` in `steps` equal factors, so that
/// `1min`, 3 and `8min` wait one, two, four and eight minutes. Each start
/// comes a minute or more after the one before, far inside systemd's start
/// limit of five in ten seconds. Only a service that is up once its program
/// was executed backs off ([`Kind::Exec`] and the like): its start job is
/// done before the run ends, so a boot does not wait for the world to
/// answer, and a try that ends asking for another is no failed start at
/// the console. A oneshot's start is its run, which a backoff would hold
/// for minutes or fail at every try; [`install`] refuses it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Backoff {
    /// The exit status that asks for another start.
    pub status: u8,
    /// The wait before the first.
    pub first: &'static str,
    /// In how many steps the wait grows to `last`.
    pub steps: u32,
    /// The longest wait.
    pub last: &'static str,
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
    /// The machine's interfaces and no socket at all: the machine's own
    /// network namespace, whose interfaces a program is attached to, and
    /// no address family -- what loading a packet filter is (decision
    /// 0086). A link that attaches it is made by the `bpf` call; netlink's
    /// way, which outlives the process, is closed.
    Interfaces,
    /// The kernel's own view of the network, and nothing of the network
    /// itself: the machine's network namespace, and netlink alone -- what
    /// changing the firewall's sets is, with no socket a packet leaves by.
    Kernel,
    /// The machine's interfaces down to their frames, over IPv4: the
    /// machine's network namespace, local sockets, IPv4's, and packet
    /// sockets -- what a DHCP server is, which answers a client that has no
    /// address yet on the interface it asked on. No IPv6.
    Link,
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
    /// Administer the system: what granting ZFS's powers, making a pool's
    /// datasets and asking a solid-state disk for its health take (Q-218).
    Administer,
    /// Speak to a device's hardware in its own commands: what asking a disk
    /// for its health through SCSI and ATA pass-through is (V5).
    ReachHardware,
    /// Read every file and search every directory, whatever their
    /// permissions say, and write nothing more: what backing up is (M19.6).
    ReadEverything,
    /// Load a BPF program and make its maps: what a packet filter before the
    /// network stack is loaded with (decision 0086), beside
    /// [`Capability::ManageNetwork`], which attaches it.
    LoadPrograms,
    /// Set a timer that wakes the machine from suspend
    /// (`CLOCK_BOOTTIME_ALARM`): what the broker of a person's alarm holds,
    /// and nothing else (decision 0138). Its unit is written without
    /// `ProtectClock=`, which would take it away again; the clock stays
    /// closed to it by the system calls and devices it is given.
    WakeAlarm,
}

/// A socket of records systemd listens on for a service
/// ([`Service::listening`]): `SOCK_SEQPACKET`, each record kept whole and
/// the connection the client's, bound to a path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listening {
    /// Where, an absolute path under `/run`.
    pub path: String,
    /// Who may connect, as a file's mode says it: `0o666` for everyone,
    /// where the service judges each connection itself.
    pub mode: u32,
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
    /// the backup's units that reach the network, though a receive takes
    /// ZFS's delegated power to mount (Q-454).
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
///
/// No logs directory: what a service of atomos's says is the journal's
/// (§12d). And no cache directory: what a service keeps that it can make
/// again is in its state directory, which the state model names as rebuilt
/// (decision 0094), so that one list says what of a machine outlives a start.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Directories {
    /// Under `/var/lib`, one the state model knows
    /// (`atomos_config::state::class`, decision 0094): kept on the pool where
    /// it is one of its places and the machine has one; on the writable
    /// layer, which is memory, otherwise, and gone at every start.
    pub state: Vec<String>,
    /// Whether the state directory is a service's the operator declares
    /// (`services:`), its own name: said in its unit as
    /// `X-AtomosOperatorService=<name>`, which systemd reads past and the
    /// build's audit reads -- a gap the state model names
    /// ([`atomos_config::state::OPERATORS`], decision 0094).
    pub operator_service: bool,
    /// Under `/run`. Gone at reboot.
    pub runtime: Vec<String>,
    /// Whether what is under `/run` outlasts each run of the service
    /// (`RuntimeDirectoryPreserve=yes`), until the machine stops: for a
    /// oneshot whose last word another program reads after it ended -- the
    /// firewall's sets' metrics. Never for a user of the moment, whose
    /// files would be left to whoever is given its uid next (§12b).
    pub runtime_preserved: bool,
    /// Under `/etc`, read-only to the service.
    pub configuration: Vec<String>,
    /// What the members of its group may do with what it keeps and leaves
    /// ([`GroupAccess`]): nothing beyond the baseline, by default.
    pub group_access: GroupAccess,
}

/// What the members of a service's group may do with its directories and
/// files, beyond the baseline's nothing: a positive act, as a group is, and
/// one of a closed list. Never for a user of the moment, whose group is its
/// own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum GroupAccess {
    /// Nothing: the baseline's `UMask=0077`, and systemd's own modes.
    #[default]
    None,
    /// Read what it writes: its state and runtime directories its group's
    /// to enter (`StateDirectoryMode=0750`, `RuntimeDirectoryMode=0750`)
    /// and every file it makes its group's to read (`UMask=0027`, in place
    /// of the baseline's `0077`). For a service whose files another reads
    /// as a member of its group -- Kea's leases, which the names of the
    /// leases and the clients the ingress program knows are read from.
    Read,
    /// Make and remove files under `/run` too
    /// (`RuntimeDirectoryMode=0770`), and nobody else may look: where it
    /// leaves requests that services of other accounts take away, each of
    /// which is in its group ([`Watch`]).
    RuntimeRequests,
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
    /// How long it may run, as systemd writes a span: `30s`, `6h` -- a
    /// oneshot to its end (`TimeoutStartSec=`, its start being its run),
    /// any other from its start (`RuntimeMaxSec=`). Past it the unit
    /// fails, said as a timeout (decision 0051's rule, on the machine).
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
            reload: Vec::new(),
            kind: Kind::Simple,
            user: User::Dynamic,
            leaves_nothing: None,
            restart: Restart::OnFailure,
            watchdog: None,
            stopped: Stopped::AsAnything,
            working_directory: None,
            environment: BTreeMap::new(),
            credentials: Vec::new(),
            optional_credentials: Vec::new(),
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
            hidden: Vec::new(),
            limits: Limits::default(),
            after: Vec::new(),
            before: Vec::new(),
            wants: Vec::new(),
            requires: Vec::new(),
            bound_to: Vec::new(),
            part_of: Vec::new(),
            reloaded_with: Vec::new(),
            mounts: Vec::new(),
            conditions: Vec::new(),
            standard_error: Output::Journal,
            wanted_by: Vec::new(),
            exception: None,
            session: None,
            listening: None,
            early: false,
            failing: Failing::Said,
            succeeding: Succeeding::Said,
            mounting: Mounting::Never,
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
            Self::ReachHardware => "CAP_SYS_RAWIO",
            Self::ReadEverything => "CAP_DAC_READ_SEARCH",
            Self::LoadPrograms => "CAP_BPF",
            Self::WakeAlarm => "CAP_WAKE_ALARM",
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
            // A backoff starts it again on its status alone, which
            // `RestartForceExitStatus=` says beside `Restart=no`.
            Self::Never | Self::Backing(_) => "no",
            Self::Always => "always",
            Self::OnFailure | Self::Recovering(_) => "on-failure",
        }
    }
}

impl Network {
    /// The address families a service may open a socket in.
    fn families(self) -> &'static str {
        match self {
            // Nothing at all, said as `none` rather than left out: an absent
            // directive allows every family, and so would an empty one.
            Self::None | Self::Interfaces => "none",
            Self::Unix => "AF_UNIX",
            Self::Internet => "AF_UNIX AF_INET AF_INET6",
            Self::Kernel => "AF_NETLINK",
            Self::Link => "AF_UNIX AF_INET AF_PACKET",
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
    if service.succeeding == Succeeding::Restarts {
        let _ = writeln!(out, "SuccessAction=reboot");
    }
    if service.kind == Kind::Held {
        let _ = writeln!(out, "StopWhenUnneeded=yes");
    }
    if matches!(service.restart, Restart::Recovering(_)) {
        let _ = writeln!(out, "StartLimitIntervalSec=0");
    }
    for (directive, units) in [
        ("Requires", &service.requires),
        ("BindsTo", &service.bound_to),
        ("PartOf", &service.part_of),
        ("ReloadPropagatedFrom", &service.reloaded_with),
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
        let _ = writeln!(out, "{directive}={}", value.said());
    }
    if service.listening.is_some() {
        // Its socket, which hands it its standard input.
        let _ = writeln!(out, "Requires={}.socket", service.name);
        let _ = writeln!(out, "After={}.socket", service.name);
    }
    if let Some(session) = &service.session {
        // The console's getty makes way, and the session starts once logins
        // are allowed at all.
        let getty = format!("getty@tty{}.service", session.console);
        let _ = writeln!(out, "Conflicts={getty}");
        let _ = writeln!(out, "After={getty} systemd-user-sessions.service");
    }
}

/// The directories `service` is given, each by its directive, and the mark
/// of a service the operator declares beside them.
fn directories(out: &mut String, service: &Service) {
    for (directive, paths) in [
        ("StateDirectory", &service.directories.state),
        ("RuntimeDirectory", &service.directories.runtime),
        ("ConfigurationDirectory", &service.directories.configuration),
    ] {
        if !paths.is_empty() {
            let _ = writeln!(out, "{directive}={}", listed(paths));
        }
    }
    if service.directories.runtime_preserved {
        let _ = writeln!(out, "RuntimeDirectoryPreserve=yes");
    }
    match service.directories.group_access {
        GroupAccess::None => {}
        GroupAccess::Read => {
            let _ = writeln!(out, "StateDirectoryMode=0750\nRuntimeDirectoryMode=0750");
        }
        GroupAccess::RuntimeRequests => {
            let _ = writeln!(out, "RuntimeDirectoryMode=0770");
        }
    }
    if service.directories.operator_service {
        let _ = writeln!(
            out,
            "{}={}",
            atomos_config::state::OPERATOR_SERVICE,
            service.name
        );
    }
}

/// Where its standard streams lead: its socket in, for a service its
/// socket starts, and what it says to the journal -- left to systemd, its
/// output would go where its input comes from, the socket; and its errors
/// to the console as well where somebody at the machine has to read them.
fn streams(out: &mut String, service: &Service) {
    let to_console =
        service.failing == Failing::Halts || service.standard_error == Output::JournalAndConsole;
    if to_console {
        // The reason the machine stops, or a word that has to leave it,
        // where somebody at it reads it.
        let _ = writeln!(out, "StandardError=journal+console");
    }
    if service.listening.is_some() {
        let _ = writeln!(out, "StandardInput=socket");
        let _ = writeln!(out, "StandardOutput=journal");
        if !to_console {
            let _ = writeln!(out, "StandardError=journal");
        }
    }
}

/// The commands of `[Service]`, in the order systemd runs them: before
/// the start, the start, after it, after the stop -- and the one a reload
/// runs.
fn commands(out: &mut String, service: &Service) {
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
    if !service.reload.is_empty() {
        let _ = writeln!(out, "ExecReload={}", command_line(&service.reload));
    }
}

/// The part of `[Service]` the caller described.
fn what_it_does(out: &mut String, service: &Service) {
    let _ = writeln!(out, "\n[Service]");
    let _ = writeln!(out, "Type={}", service.kind.directive());
    streams(out, service);
    if matches!(service.kind, Kind::Standing | Kind::Held) {
        let _ = writeln!(out, "RemainAfterExit=yes");
    }
    commands(out, service);
    let _ = writeln!(out, "Restart={}", service.restart.directive());
    let waits = match service.restart {
        Restart::Backing(backoff) => {
            let _ = writeln!(out, "RestartForceExitStatus={}", backoff.status);
            Some((backoff.first, backoff.steps, backoff.last))
        }
        Restart::Recovering(recovery) => Some((recovery.first, recovery.steps, recovery.last)),
        Restart::Never | Restart::Always | Restart::OnFailure => None,
    };
    if let Some((first, steps, last)) = waits {
        let _ = writeln!(out, "RestartSec={first}");
        let _ = writeln!(out, "RestartSteps={steps}");
        let _ = writeln!(out, "RestartMaxDelaySec={last}");
    }
    if let Some(watchdog) = &service.watchdog {
        let _ = writeln!(out, "WatchdogSec={watchdog}");
    }
    let stopping: &[&str] = match service.stopped {
        Stopped::AsAnything => &[],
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
    for name in &service.optional_credentials {
        let _ = writeln!(out, "SetCredential={name}:");
    }

    directories(out, service);
    if !service.writable.is_empty() {
        let _ = writeln!(out, "ReadWritePaths={}", listed(&service.writable));
    }
    if !service.readable.is_empty() {
        let _ = writeln!(out, "ReadOnlyPaths={}", listed(&service.readable));
    }
    if !service.hidden.is_empty() {
        // Each where it is: one not made yet -- another service's runtime
        // before its start -- is nothing to hide, where systemd would
        // otherwise refuse to start the unit at all.
        let hidden: Vec<String> = service
            .hidden
            .iter()
            .map(|path| format!("-{path}"))
            .collect();
        let _ = writeln!(out, "InaccessiblePaths={}", listed(&hidden));
    }

    limited(out, &service.limits, service.kind);
}

/// How much of the machine a service of `kind` may use, as its unit says it.
fn limited(out: &mut String, limits: &Limits, kind: Kind) {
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
        // A oneshot's start is its run; any other's run begins once it
        // started.
        let directive = match kind {
            Kind::Oneshot | Kind::Standing | Kind::Held => "TimeoutStartSec",
            Kind::Simple | Kind::Exec | Kind::Notify | Kind::Forking => "RuntimeMaxSec",
        };
        let _ = writeln!(out, "{directive}={time}");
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
        if session.screen == Screen::Text {
            "tty"
        } else {
            "journal"
        }
    );
    let _ = writeln!(out, "StandardError=journal");
    let _ = writeln!(out, "UtmpIdentifier={tty}");
    let _ = writeln!(out, "UtmpMode=user");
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
    if let Some(session) = &service.session {
        session_confined(out, session);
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
        if *directive == "ProtectClock" && service.capabilities.contains(&Capability::WakeAlarm) {
            // systemd's ProtectClock= takes CAP_WAKE_ALARM out of the bounding
            // set again; what else it does holds without it: the calls that
            // set the clock are outside @system-service, the real-time
            // clock's device behind DevicePolicy=closed, and CAP_SYS_TIME
            // outside the bounding set written above.
            let _ = writeln!(
                out,
                "# ProtectClock= left out: it would take CAP_WAKE_ALARM away again; \
                 the clock's calls and device stay closed to it."
            );
            continue;
        }
        let value = service
            .exception
            .and_then(|exception| exception.narrows(directive))
            .unwrap_or(value);
        // What its group reads of it, said in its directories.
        let value =
            if *directive == "UMask" && service.directories.group_access == GroupAccess::Read {
                "0027"
            } else {
                value
            };
        let _ = writeln!(out, "{directive}={value}");
        if *directive == "SystemCallFilter"
            && let Some(calls) = service
                .exception
                .map(Exception::calls)
                .filter(|calls| !calls.is_empty())
        {
            let _ = writeln!(out, "SystemCallFilter={}", calls.join(" "));
        }
        if *directive == "SystemCallFilter" && service.mounting == Mounting::OwnNamespace {
            let _ = writeln!(
                out,
                "SystemCallFilter={}\nPrivateMounts=yes",
                SystemCalls::Mount.group()
            );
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
        // Said where the build's audit reads it: the one way a unit of an
        // image sees the whole of /proc.
        if exception.lifts("ProcSubset") {
            let _ = writeln!(
                out,
                "{}=a granted exception of CONTRIBUTING §15",
                atomos_config::accounts::WHOLE_PROC
            );
        }
    }
}

/// What a session's confinement holds of the machine (`session`): its
/// devices, and the person's bus where it is given.
fn session_confined(out: &mut String, session: &Session) {
    // A session's console is the one device it opens itself: the screen and
    // the input are handed over by logind, opened by logind, and need no
    // grant. The policy is the
    // unit's cgroup's, which the session's processes leave for logind's scope
    // (Q-154).
    //
    // So what they may open is held where they cannot leave it, in their
    // mount namespace: a `/dev` of their own with nothing in it but the
    // pseudo devices, the console, and -- for a compositor that names a
    // device by its node ([`Screen::NodesBound`]) -- the graphics cards and
    // the input, whose nodes it hands logind the numbers of. One that reads
    // the numbers from `/sys` ([`Screen::NodesFromLogind`]) has none of
    // them: what it holds of the seat is what logind hands over. Not the
    // machine's disks, its memory or anything else plugged in (Q-154).
    let _ = writeln!(out, "DeviceAllow=/dev/tty{} rw", session.console);
    let _ = writeln!(out, "PrivateDevices=yes");
    let _ = writeln!(out, "BindPaths=/dev/tty{}", session.console);
    if session.screen == Screen::NodesBound {
        let _ = writeln!(out, "BindPaths=-/dev/dri -/dev/input");
    }
    if let Some(bus) = &session.bus {
        let _ = writeln!(
            out,
            "BindReadOnlyPaths=-/run/user/{}/bus:{}",
            bus.uid, bus.at
        );
    }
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
        .chain(service.listening.iter().flat_map(|_| {
            let socket = format!("{}.socket", service.name);
            [
                Place::path(format!("{DIRECTORY}/{socket}")),
                Place::path(format!("{DIRECTORY}/sockets.target.wants/{socket}")),
            ]
        }))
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
            path: format!("{DIRECTORY}/{}.d/{HARDENING_DROP_IN}", daemon.unit),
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

/// Make a unit the image already has a check of the boot's assessment
/// (Q-383, decision 0078): `boot-complete.target` requires it, as
/// `systemctl add-requires boot-complete.target <unit>` makes it, and is
/// ordered after it by a drop-in of the unit's own,
/// [`BOOT_CHECK`]. A target is ordered after what it requires by the
/// unit's default dependencies alone, which a unit of
/// `DefaultDependencies=no` -- `nftables.service` -- does not have: the
/// target, and with it the version marked good, would otherwise be reached
/// before the check finished, or failed. The same drop-in restarts the unit
/// without passing through the failed state (`RestartMode=direct`): a
/// failure a restart mends fails neither the target's start nor the unit,
/// and the unit fails -- the version on trial falling back at once, as the
/// updater has a failed check do -- only once it restarts no more. Where
/// the package's unit restarts by itself, its own `Restart=` and limits
/// hold; where it does not -- `nftables.service`, chrony's -- the drop-in
/// gives it [`CHECK_RESTARTS`]: a check is a unit a passing fault -- a link
/// down a moment, the TPM silent -- must not fail for good on the first
/// try, as that costs a version its trial.
///
/// For the units a machine's role cannot do without, each said by the module
/// that runs it, where it enables it -- the updates module's page lists them.
/// A version on trial whose such unit fails to start does not reach the
/// target, is never marked good by `systemd-bless-boot`, and falls back. On
/// an ordinary start of a version marked good, nothing pulls the target in,
/// and the unit failing is a unit failed: an alert, never a fallback.
///
/// # Errors
///
/// [`Error::Tree`] naming the link or the drop-in.
pub fn boot_critical(rootfs: &mut Rootfs, unit: &str) -> Result<(), Error> {
    // The unit where it is: one of this project's, installed before, or the
    // package's.
    let own = format!("{DIRECTORY}/{unit}");
    let file = if rootfs.exists(&own) {
        own
    } else {
        format!("{PACKAGED}/{unit}")
    };
    rootfs
        .link(
            &format!("{DIRECTORY}/boot-complete.target.requires/{unit}"),
            &file,
        )
        .map_err(doing(format!(
            "making {unit} a check boot-complete.target waits for"
        )))?;
    let restarts = rootfs
        .read(&file)
        .is_some_and(|text| restarts_by_itself(&String::from_utf8_lossy(text)));
    let [limits, restart] = if restarts { ["", ""] } else { CHECK_RESTARTS };
    systemfile::install(
        rootfs,
        &SystemFile {
            path: format!("{DIRECTORY}/{unit}.d/{BOOT_CHECK}"),
            contents: format!(
                "[Unit]\nBefore=boot-complete.target\n{limits}\n[Service]\n{restart}\
                 RestartMode=direct\n"
            ),
            because: format!("{unit}, a check boot-complete.target is ordered after"),
        },
    )
}

/// What [`boot_critical`] writes for `unit`: the link that makes
/// `boot-complete.target` require it, and its drop-in -- what a step that
/// makes a check says it writes.
#[must_use]
pub fn made_a_boot_check(unit: &str) -> Vec<Place> {
    vec![
        Place::path(format!("{DIRECTORY}/boot-complete.target.requires/{unit}")),
        Place::path(format!("{DIRECTORY}/{unit}.d/{BOOT_CHECK}")),
    ]
}

/// The drop-in [`boot_critical`] orders a check before `boot-complete.target`
/// by.
pub const BOOT_CHECK: &str = "10-atomos-boot-check.conf";

/// What [`BOOT_CHECK`] gives a check whose package's unit does not restart
/// by itself, under `[Unit]` and under `[Service]`: three starts a minute,
/// five seconds apart -- a fault that passes within ten seconds passes the
/// check, and one that does not fails it within a quarter of a minute, the
/// version on trial falling back at once. `on-failure` is what a oneshot
/// unit -- `nftables.service` -- may restart on.
pub const CHECK_RESTARTS: [&str; 2] = [
    "StartLimitIntervalSec=1min\nStartLimitBurst=3\n",
    "Restart=on-failure\nRestartSec=5s\n",
];

/// Whether the unit file `text` restarts the unit by itself: its last
/// `Restart=` one other than `no` -- systemd's default where it says none.
fn restarts_by_itself(text: &str) -> bool {
    text.lines()
        .rev()
        .find_map(|line| line.trim().strip_prefix("Restart="))
        .is_some_and(|restart| !matches!(restart.trim(), "" | "no"))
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
/// ([`Conditions`]): what systemd calls it, what it needs, is bound to and
/// starts after, what runs before its command, the command it runs, what
/// runs once that has or once it reloaded, and the credentials
/// systemd gives it as it starts — in a drop-in of this project's own, the package's unit as it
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
    /// Units it runs while they run, and no longer (`BindsTo=`): stopped
    /// when one stops for whatever reason -- a crash among them -- where
    /// [`Changed::requires`] follows a stop that was asked for alone; with
    /// `after` naming them, it does not start until they have.
    pub bound_to: &'a [&'a str],
    /// Units it would like started with it, and does not need (`Wants=`).
    pub wants: &'a [&'a str],
    /// Units whose stop and restart it follows (`PartOf=`): stopped when one
    /// is stopped, started again when one is -- and nothing else of theirs.
    pub part_of: &'a [&'a str],
    /// What runs before the command, in order, each word by word
    /// (`ExecStartPre=`): each runs to completion, and one that fails fails
    /// the start -- the command never runs.
    pub start_before: &'a [&'a [&'a str]],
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
    /// What runs once its reload has, in order, each word by word, after
    /// the package's own: a reload of nftables' ruleset, which empties the
    /// firewall's sets, has them filled again.
    pub reloaded: &'a [&'a [&'a str]],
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
        .chain(changed.bound_to)
        .chain(changed.wants)
        .chain(changed.part_of)
        .find(|unit| !unit_name(unit))
    {
        return Some(format!("{unit:?} is not a unit's name"));
    }
    let commands = std::iter::once(changed.start)
        .filter(|start| !start.is_empty())
        .chain(changed.start_before.iter().copied())
        .chain(changed.then.iter().copied())
        .chain(changed.reloaded.iter().copied());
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

/// The drop-in [`upheld`] writes.
pub const UPHOLDS: &str = "10-atomos-upholds.conf";

/// What [`upheld`] writes for the unit `by`: what a step that has a unit
/// upheld says it writes.
#[must_use]
pub fn upholding(by: &str) -> Place {
    Place::path(format!("{DIRECTORY}/{by}.d/{UPHOLDS}"))
}

/// The drop-in by which the unit `by` upholds `unit` (`Upholds=`): while
/// `by` is active, systemd starts `unit` whenever it finds it inactive or
/// failed, with no job queued for it -- for a device's unit, at every
/// appearance of the device, and again once a stop its going queued has
/// run, should it have come back before. Its own drop-in, [`UPHOLDS`], so
/// that nothing else of `by` is touched.
///
/// # Errors
///
/// [`Error::Unsupported`] for a name that is no unit's or a reason that is
/// not one line; [`Error::Tree`], naming the drop-in.
pub fn upheld(rootfs: &mut Rootfs, by: &str, unit: &str, because: &str) -> Result<(), Error> {
    if !unit_name(by) || !unit_name(unit) || because.contains(['\n', '\r']) {
        return Err(Error::Unsupported {
            module: ID,
            problem: format!(
                "the upholding of {unit:?} by {by:?}: each a unit's name as systemd spells one, \
                 and why on one line"
            ),
        });
    }
    systemfile::install(
        rootfs,
        &SystemFile {
            path: format!("{DIRECTORY}/{by}.d/{UPHOLDS}"),
            contents: format!("[Unit]\nUpholds={unit}\n"),
            because: because.to_owned(),
        },
    )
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
    if changed.description.is_some()
        || !changed.requires.is_empty()
        || !changed.after.is_empty()
        || !changed.bound_to.is_empty()
        || !changed.wants.is_empty()
        || !changed.part_of.is_empty()
    {
        out.push_str("[Unit]\n");
        if let Some(description) = changed.description {
            let _ = writeln!(out, "Description={}", description.replace('%', "%%"));
        }
        if !changed.requires.is_empty() {
            let _ = writeln!(out, "Requires={}", changed.requires.join(" "));
        }
        if !changed.bound_to.is_empty() {
            let _ = writeln!(out, "BindsTo={}", changed.bound_to.join(" "));
        }
        if !changed.part_of.is_empty() {
            let _ = writeln!(out, "PartOf={}", changed.part_of.join(" "));
        }
        if !changed.wants.is_empty() {
            let _ = writeln!(out, "Wants={}", changed.wants.join(" "));
        }
        if !changed.after.is_empty() {
            let _ = writeln!(out, "After={}", changed.after.join(" "));
        }
    }
    if !changed.start.is_empty()
        || !changed.start_before.is_empty()
        || !changed.then.is_empty()
        || !changed.credentials.is_empty()
        || !changed.environment.is_empty()
        || !changed.groups.is_empty()
        || !changed.reloaded.is_empty()
    {
        out.push_str("[Service]\n");
        for before in changed.start_before {
            let _ = writeln!(out, "ExecStartPre={}", command(before));
        }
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
        for reloaded in changed.reloaded {
            let _ = writeln!(out, "ExecReload={}", command(reloaded));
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
    if let Some(listening) = &service.listening {
        let socket = format!("{}.socket", service.name);
        systemfile::install(
            rootfs,
            &SystemFile {
                path: format!("{DIRECTORY}/{socket}"),
                contents: socket_unit(service, listening),
                because: format!("the socket of the {} service", service.name),
            },
        )?;
        rootfs
            .link(
                &format!("{DIRECTORY}/sockets.target.wants/{socket}"),
                &format!("../{socket}"),
            )
            .map_err(doing(format!("enabling {socket} for sockets.target")))?;
    }
    Ok(())
}

/// The `.socket` unit of a service [`Service::listening`] on `listening`:
/// one socket of records, its directory everyone's to enter, the socket
/// handed whole to the one process it starts.
fn socket_unit(service: &Service, listening: &Listening) -> String {
    format!(
        "[Unit]\n\
         Description=The socket of: {}\n\
         \n\
         [Socket]\n\
         ListenSequentialPacket={}\n\
         SocketMode={:04o}\n\
         DirectoryMode=0755\n\
         Accept=no\n\
         \n\
         [Install]\n\
         WantedBy=sockets.target\n",
        service.description.replace('%', "%%"),
        listening.path,
        listening.mode
    )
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

/// A path unit: a service started for as long as a request of another's
/// is there, which the service takes away before it reads anything.
///
/// Level-triggered (`PathExists=`), never edge-triggered (`PathChanged=`):
/// systemd watches no path of a path unit while the unit it starts runs,
/// and checks its paths again as that unit ends. A request made while the
/// service runs is still there then, and the service is started again; a
/// file written while it ran would be missed until the next write
/// (systemd.path(5), stage 3 at d03b39fa).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Watch<'a> {
    /// The service it starts, without `.service`; the path unit has its name.
    pub service: &'a str,
    /// What it is for, one line.
    pub description: &'a str,
    /// The request, a file whose being there starts the service
    /// (`PathExists=`): at once where it is there as the path unit starts,
    /// once it is made, and again as the service ends where it was made
    /// again. The service's first step removes it, or it is started again
    /// and again until systemd's start limit fails it.
    pub file: &'a str,
}

/// Write a path unit for a service, started by a request
/// ([`Watch::file`]), and enable it for `paths.target`.
///
/// # Errors
///
/// [`Error::Unsupported`] for a part that is not one line, or nothing, or a
/// file that is not an absolute path; [`Error::Tree`], naming the unit.
pub fn watch(rootfs: &mut Rootfs, watch: &Watch<'_>) -> Result<(), Error> {
    if let Some(part) = [watch.service, watch.description, watch.file]
        .into_iter()
        .find(|part| {
            part.trim().is_empty() || part.contains(char::is_control) || part.contains('%')
        })
        .or_else(|| {
            (!watch.file.starts_with('/') || watch.file.contains(' ')).then_some(watch.file)
        })
    {
        return Err(Error::Unsupported {
            module: ID,
            problem: format!(
                "the path unit of {}: {part:?} is not one line a unit says as it is",
                watch.service
            ),
        });
    }
    let name = format!("{}.path", watch.service);
    systemfile::install(
        rootfs,
        &SystemFile {
            path: format!("{DIRECTORY}/{name}"),
            contents: format!(
                "[Unit]\n\
                 Description={}\n\
                 \n\
                 [Path]\n\
                 PathExists={}\n\
                 Unit={}.service\n\
                 \n\
                 [Install]\n\
                 WantedBy=paths.target\n",
                watch.description, watch.file, watch.service
            ),
            because: format!("what starts {}", watch.service),
        },
    )?;
    rootfs
        .link(
            &format!("{DIRECTORY}/paths.target.wants/{name}"),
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
    fn a_check_that_does_not_restart_by_itself_is_given_restarts_and_one_that_does_keeps_its_own() {
        let mut rootfs = atomos_modulekit::rootfs::Rootfs::new();
        for (unit, text) in [
            ("nftables.service", "[Service]\nType=oneshot\n"),
            (
                "ssh.service",
                "[Service]\nRestart=no\nRestart=on-failure\nType=notify\n",
            ),
            (
                "chrony.service",
                "[Service]\nRestart=on-failure\nRestart=\n",
            ),
        ] {
            rootfs
                .write(
                    &format!("{}/{unit}", super::PACKAGED),
                    text.as_bytes(),
                    0o644,
                )
                .expect("written");
        }
        let given = |rootfs: &mut atomos_modulekit::rootfs::Rootfs, unit: &str| {
            super::boot_critical(rootfs, unit).expect("made a check");
            let path = format!("{}/{unit}.d/{}", super::DIRECTORY, super::BOOT_CHECK);
            let text = String::from_utf8(rootfs.read(&path).expect("the drop-in").to_vec());
            let text = text.expect("text");
            // Past the two lines that say who wrote it.
            text.splitn(3, '\n').nth(2).expect("a body").to_owned()
        };
        let restarted = format!(
            "[Unit]\nBefore=boot-complete.target\n{}\n[Service]\n{}RestartMode=direct\n",
            super::CHECK_RESTARTS[0],
            super::CHECK_RESTARTS[1]
        );
        assert_eq!(given(&mut rootfs, "nftables.service"), restarted);
        // A `Restart=` reset to none is none; one the package's unit is not
        // there to say, none either.
        assert_eq!(given(&mut rootfs, "chrony.service"), restarted);
        assert_eq!(given(&mut rootfs, "kea-dhcp4-server.service"), restarted);
        assert_eq!(
            given(&mut rootfs, "ssh.service"),
            "[Unit]\nBefore=boot-complete.target\n\n[Service]\nRestartMode=direct\n"
        );
        // A unit of this project's own, where it was installed: the target
        // requires it there, and its own `Restart=` is read.
        rootfs
            .write(
                &format!("{}/atomos-own.service", super::DIRECTORY),
                b"[Service]\nRestart=on-failure\n",
                0o644,
            )
            .expect("written");
        assert_eq!(
            given(&mut rootfs, "atomos-own.service"),
            "[Unit]\nBefore=boot-complete.target\n\n[Service]\nRestartMode=direct\n"
        );
        let required = rootfs
            .entry(&format!(
                "{}/boot-complete.target.requires/atomos-own.service",
                super::DIRECTORY
            ))
            .map(|entry| entry.content.clone());
        assert_eq!(
            required,
            Some(atomos_modulekit::rootfs::Content::Symlink(format!(
                "{}/atomos-own.service",
                super::DIRECTORY
            )))
        );
        assert_eq!(
            super::made_a_boot_check("atomos-own.service"),
            [
                super::Place::path(format!(
                    "{}/boot-complete.target.requires/atomos-own.service",
                    super::DIRECTORY
                )),
                super::Place::path(format!(
                    "{}/atomos-own.service.d/{}",
                    super::DIRECTORY,
                    super::BOOT_CHECK
                )),
            ]
        );
    }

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
