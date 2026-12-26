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

mod accepting;
mod commands;
mod container_host;
mod drop_ins;
mod mounts;
pub mod person;
pub mod presets;
mod reaching;
mod record;
mod sealing;
mod serving;
mod session;
pub mod slices;
mod sockets;
mod targets;
mod timers;
mod user;

mod clock;
mod escaping;
mod sayable;
// A package's services of a person's, confined by a drop-in.
mod user_daemon;

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::num::NonZeroU8;

use atomos_config::accounts::{LEAVES_NOTHING, MACHINE_PIDS};
use atomos_config::layers::Layer;
use atomos_config::schema::Config;
use atomos_modulekit::build::Build;
use atomos_modulekit::effects::Place;
use atomos_modulekit::material::Generated;
use atomos_modulekit::module::{Error, Module, ModuleId};
use atomos_modulekit::rootfs::Rootfs;
use atomos_modulekit::step::Step;
use atomos_programs::HomePlace;

use crate::systemfile::{self, SystemFile};
use clock::protect_clock_left_out;
use drop_ins::unloadable;
use escaping::{command_line, listed, quoted};
use reaching::families;
use sayable::{left_behind, unlisted_makeshift, unsayable};
use session::{SESSION_UNSET, session_and_bus_confined};

pub use accepting::{Accepting, Address, Answers};
pub use clock::ClockAccess;
pub use commands::Command;
pub use drop_ins::{
    Amount, BOOT_CHECK, Bounded, CHECK_RESTARTS, Carried, Changed, Conditions, Daemon, Failed,
    PLACED, Protection, UPHOLDS, boot_critical, boot_verdict, bound, carried, change, condition,
    harden, made_a_boot_check, place, upheld, upholding,
};
pub(crate) use mounts::written_at_boot;
pub use mounts::{Dataset, Held, Mount, bpf, dataset, held, in_memory, mount};
pub use reaching::Network;
pub use record::placed_by_the_builder;
pub use sealing::{
    EARLY_TPM_UNITS, TPM_GROUP, TPM_STACK, TpmRole, hold_the_pcr_barrier, unconfigured,
};
pub use serving::Serving;
pub use session::{
    MESA_ENVIRONMENT, PersonBus, RENDER_NODES, SOFTWARE_RASTERISER, Screen, Session,
};
pub use sockets::{Framing, Listening};
pub use targets::{Target, target};
pub use timers::{Deadline, First, Timer, Watch, deadline, timer, watch, written_by_deadline};
pub use user::run_as;
pub use user_daemon::{UserDaemon, harden_user};

/// The name the configuration and the build log use.
pub const ID: ModuleId = ModuleId::new("systemd-unit");

/// Where units live. `/etc`, not `/usr`, because these are this machine's
/// units and not the distribution's.
pub(crate) const DIRECTORY: &str = "/etc/systemd/system";

/// Where systemd looks for a generator of the machine's own
/// (`systemd.generator(7)`), before its own under
/// `/usr/lib/systemd/system-generators`: a generator of atomos's is linked
/// here ([`generator`]).
const GENERATORS: &str = "/etc/systemd/system-generators";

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
    /// The layer it stands in, and so the slice it runs in (decision 0152):
    /// [`Layer::Workload`] unless the caller declares it in the base --
    /// protection is a privilege, and a privilege is declared, as a
    /// capability is.
    pub layer: Layer,
    /// What it does when it stops.
    pub restart: Restart,
    /// How long it may go without telling systemd it is alive
    /// (`WatchdogSec=`), as systemd reads a span: past it, systemd takes it
    /// for hung, kills it and starts it again as [`Service::restart`] says.
    /// For a [`Kind::Notify`] service alone, which says it is alive over the
    /// same socket it says it is ready on.
    pub watchdog: Option<String>,
    /// How many descriptors systemd keeps for it across a restart, in its
    /// file descriptor store (`FileDescriptorStoreMax=`): what the program
    /// hands systemd over `sd_notify` (`FDSTORE=1`) is handed back to the
    /// program systemd starts in its place -- a crash's restart, or one
    /// asked for -- and let go once the unit has stopped for good. Its main
    /// process alone may then tell systemd (`NotifyAccess=main`), whatever
    /// its [`Kind`]. What a restart must know of the run before it: the
    /// compositor's lock, which a crash must never undo.
    pub kept_descriptors: Option<NonZeroU8>,
    /// How it is told to stop.
    pub stopped: Stopped,
    /// The directory it starts in, if it cares.
    pub working_directory: Option<String>,
    /// Variables it is started with.
    pub environment: BTreeMap<String, String>,
    /// A file of variables systemd reads as it starts it
    /// (`EnvironmentFile=`), after [`Service::environment`]: one another
    /// unit writes for it, which must be there -- without it the service
    /// does not start, and its unit says why.
    pub environment_file: Option<String>,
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
    /// What it may do with the kernel's discipline of the clock, short of
    /// setting it, which is [`Capability::SetClock`]'s.
    pub clock: ClockAccess,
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
    /// Units it would like, started again whenever found stopped while it
    /// is up (`Upholds=`): a [`Service::wants`] that holds on -- one stopped
    /// by hand, or whose start failed, is started anew, at most 16 times in
    /// 10 s (systemd's own bound), where one that failed in its run comes
    /// back after its own waits.
    pub upholds: Vec<String>,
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
    /// Units started when it fails for good (`OnFailure=`): once it is
    /// `failed` -- a restart's start limit reached among the ways --, not
    /// at each crash a restart answers, which a service that restarts
    /// passes without the failed state (`RestartMode=direct`).
    pub on_failure: Vec<String>,
    /// Paths whose filesystems it cannot run without: it starts once what is
    /// mounted there is, and not on the layer underneath. A state directory
    /// kept on a dataset is the case (Q-093).
    pub mounts: Vec<String>,
    /// What systemd asks before it starts it, each a condition's directive
    /// and its value: `("ConditionVirtualization", "kvm")`. One
    /// that does not hold skips the start, which is no failure.
    pub conditions: Vec<(String, String)>,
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
    /// The person's own bus, for a unit of the person's session that serves
    /// on it or calls over it: `None` for one that speaks to none.
    pub person_bus: Option<PersonBus>,
    /// The socket systemd listens on for it, for a service its first
    /// connection starts: a `.socket` unit of the service's name written
    /// beside it and enabled for `sockets.target`, the socket handed to the
    /// one process as its standard input (`StandardInput=socket`,
    /// `Accept=no`) -- so that no descriptor's number is taken on trust.
    pub listening: Option<Listening>,
    /// The connections systemd accepts for it, an instance of the service
    /// -- written as the template `<name>@.service` -- for each, beside a
    /// `.socket` unit of its name enabled for `sockets.target`
    /// ([`Accepting`]). Never beside [`Service::listening`].
    pub accepting: Option<Accepting>,
    /// The sockets systemd binds on the network for it, for a service that
    /// answers on the network and binds nothing itself: a `.socket` unit of
    /// the service's name written beside it and enabled for
    /// `sockets.target`, every socket handed to it as it starts
    /// (`LISTEN_FDS`, `sd_listen_fds(3)`), whatever started it. Never beside
    /// [`Service::listening`] or [`Service::accepting`], whose socket units
    /// have the same name.
    pub serving: Option<Serving>,
    /// The steps of a oneshot that runs several, in order, each run to its
    /// end before the next (`ExecStart=`, a line each): for a start one of
    /// whose steps runs outside the sandbox, or may fail without failing
    /// the start ([`Command`]). With them [`Service::start`] is empty: one
    /// way to say a start.
    pub commands: Vec<Command>,
    /// What decides whether it runs at all, in order (`ExecCondition=`):
    /// one that ends 1 to 254 skips the start, which is no failure; one that
    /// ends 255 fails it.
    pub run_if: Vec<Command>,
    /// Credentials systemd imports for it from what the machine was handed
    /// at boot -- a hypervisor's SMBIOS among it -- by name
    /// (`ImportCredential=`): in memory, the service's alone.
    pub imported_credentials: Vec<String>,
    /// The environment variable its processes find the boot's identifier
    /// in, as systemd says it (`%b`): where the kernel says it, `/proc/sys`,
    /// is hidden from a unit by `ProcSubset=pid`.
    pub boot_in: Option<String>,
    /// Of `/run`, an empty one of its own (`TemporaryFileSystem=/run`), and
    /// in it these alone, read-only ([`Shown`]): no socket of systemd's or
    /// of another daemon's is there for it to reach, and none a later
    /// systemd adds. `None` leaves it the machine's.
    pub own_run: Option<Vec<Shown>>,
    /// How it sees `/dev` ([`DevSeen`]).
    pub dev: DevSeen,
    /// Whose PID namespace a service account's processes run in
    /// ([`Pids`]). Root's is its case's (`Root::shares_processes`).
    pub pids: Pids,
    /// The exit status a run ends with that refused what it was handed and
    /// said so, or whose wait ran out on what is the world's doing and not
    /// the machine's -- `atomos-time wait`'s 3, a clock no server set within
    /// it, which a boot's assessment, failing on any unit failed, would
    /// otherwise count against the version that runs: no failure of the
    /// unit (`SuccessExitStatus=`).
    pub refused_status: Option<u8>,
    /// How long its start may take, for one whose start is not its run --
    /// a oneshot's is its [`Limits::time`] (`TimeoutStartSec=`).
    pub start_patience: Option<Patience>,
    /// How often it may be started ([`Starts`]).
    pub starts: Starts,
    /// The service, by its name without `.service`, systemd starts once
    /// this one succeeded (`OnSuccess=`): a step that has to run where this
    /// one cannot reach -- the machine started again, on a reason this one
    /// left ([`Succeeding::Restarts`]).
    pub then_starts: Option<String>,
    /// What pulls it in. Empty means nothing starts it, which is right for a
    /// service a timer or a socket activates.
    pub wanted_by: Vec<String>,
    /// Whether it runs before the local filesystems are mounted, as what they
    /// are mounted from has to be -- a pool imported: none of systemd's
    /// default dependencies, which would order it after them, so that it is
    /// ordered by [`Service::after`] and [`Service::before`] -- but the two
    /// of them that end it at a shutdown (`Conflicts=` and
    /// `Before=shutdown.target`), which it keeps. The same for a service no
    /// target it is wanted by may wait for, which those dependencies would
    /// order after it: the waiter that provides `time-sync.target`, as
    /// systemd's own `systemd-time-wait-sync`.
    pub early: bool,
    /// What its failing does to the machine.
    pub failing: Failing,
    /// What its succeeding does to the machine.
    pub succeeding: Succeeding,
    /// Whether it mounts a filesystem ([`Mounting`]).
    pub mounting: Mounting,
    /// The slice of the system's manager it runs in (`Slice=`), where it is
    /// not its layer's ([`Service::layer`]): a unit of a person's session
    /// below their account's slice, and a program of a person's session in
    /// that person's session slice (`atomos_peer::unit::session_slice`,
    /// decision D-20261223-0720-3).
    pub slice: Option<String>,
    /// How much the kernel weighs it, in thousandths of the bound met, when
    /// it picks what to kill for memory (`OOMScoreAdjust=`, `oom_score_adj`
    /// of proc(5)): `None` leaves it the system manager's own, 0; a person's
    /// session's units say theirs, below what the person's service manager
    /// gives the person's apps.
    pub oom_score_adjust: Option<i16>,
    /// What of a person's own a program of the person's session sees
    /// ([`PersonsOwn`]): `None` for every other service.
    pub persons_own: Option<PersonsOwn>,
}

/// What of a person's own a program of the person's session -- a system
/// unit that runs as the person, the shell's parts among them -- sees,
/// where the baseline hides the person's runtime directory and home from
/// it (`ProtectHome=`): the runtime directory, bound in below the unit's
/// own (`BindPaths=`), which holds the person's bus and the settings'
/// notification file; and the places of the home it reads or writes
/// ([`PersonsOwn::places`]), each bound in below the unit's own -- read-only
/// where it only reads (`BindReadOnlyPaths=`) -- and made, the person's,
/// before the session starts (the storage module's rule from the same
/// list). Its processes are told each by the variables a program of a
/// session reads them by ([`PersonsOwn::environment`]), and nothing else of
/// the home is there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersonsOwn {
    /// The person's user id, whose runtime directory is
    /// `/run/user/<uid>`.
    pub uid: u32,
    /// The person's home.
    pub home: String,
    /// The places of the home it sees.
    pub places: &'static [HomePlace],
}

impl PersonsOwn {
    /// The variables a program of the session finds what it sees by, below
    /// `at`, the unit's own runtime directory: its runtime directory, its
    /// bus, and the base directory of each place's, once.
    #[must_use]
    pub fn environment(&self, at: &str) -> Vec<(String, String)> {
        let mut variables = vec![
            ("XDG_RUNTIME_DIR".to_owned(), format!("{at}/runtime")),
            (
                "DBUS_SESSION_BUS_ADDRESS".to_owned(),
                format!("unix:path={at}/runtime/bus"),
            ),
        ];
        for place in self.places {
            let variable = (
                place.base.variable().to_owned(),
                format!("{at}/{}", place.base.word()),
            );
            if !variables.contains(&variable) {
                variables.push(variable);
            }
        }
        variables
    }

    /// The binds, below `at`, the unit's own runtime directory: each place
    /// left out where it is not there (systemd's `-`). systemd binds a
    /// place as root and follows a link of the person's on its path, so
    /// the program judges the object bound, not the path, before it reads
    /// it (`atomos_syscall::fs::handed`, docs/modules/desktop.md).
    fn binds(&self, at: &str) -> Vec<String> {
        std::iter::once(format!("BindPaths=/run/user/{}:{at}/runtime", self.uid))
            .chain(self.places.iter().map(|place| {
                format!(
                    "{}=-{}:{at}/{}/{}",
                    if place.writes {
                        "BindPaths"
                    } else {
                        "BindReadOnlyPaths"
                    },
                    place.path(&self.home),
                    place.base.word(),
                    place.name
                )
            }))
            .collect()
    }
}

/// A path of the machine's `/run` a service with a `/run` of its own is
/// shown, read-only ([`Service::own_run`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Shown {
    /// The path, under `/run`.
    pub path: String,
    /// Whether the service cannot start without it: a path another service
    /// makes, which may not be there yet, is left out where it is not
    /// (systemd's `-`).
    pub needed: bool,
}

/// How a service sees `/dev` ([`Service::dev`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DevSeen {
    /// As its devices allow: the machine's, or a private one
    /// ([`Service::private_devices`]), each node opened as the device
    /// policy allows.
    AsItsDevicesAllow,
    /// Read-only, bound so (`BindReadOnlyPaths=/dev`): no link udev made is
    /// replaced, and a device node opens as the device policy allows. Not
    /// `ReadOnlyPaths=/dev`, which the API filesystems' own mounts leave
    /// writable (measured on systemd 257, 2026-12-14).
    ReadOnly,
}

/// Whose PID namespace a service account's processes run in
/// ([`Service::pids`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pids {
    /// The machine's.
    Machine,
    /// Each process the first of one of its own (`PrivatePIDs=yes`), for a
    /// service of an account whose instances -- one for each connection --
    /// must not signal one another: one taken over cannot signal another's
    /// away; and for a program a person stands in front of and could lead
    /// astray -- a kiosk's -- which then sees no process but its own, and
    /// has no number to signal another by. It keeps running only where it
    /// handles `SIGTERM`, which no other signal than `SIGKILL` reaches it as
    /// the first of one.
    Own,
    /// The machine's, and the processes of other accounts that ask it read
    /// by number -- which unit asks, from `/proc/<pid>` of the process its
    /// socket names -- for the reason given: `ProtectProc=invisible`, which
    /// hides from it every process of another uid (`hidepid=`, proc(5)), is
    /// left out, its `/proc` still the processes alone (`ProcSubset=pid`),
    /// and the reason said in its unit as
    /// [`atomos_config::accounts::MACHINE_PIDS`], as root's cases say theirs.
    Callers(&'static str),
}

/// How often a service may be started ([`Service::starts`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Starts {
    /// Within systemd's limit of five starts in ten seconds.
    Limited,
    /// However often it is asked (`StartLimitIntervalSec=0`): for a oneshot
    /// each of several others starts again before it runs.
    Unlimited,
}

/// How long a service's start may take ([`Service::start_patience`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Patience {
    /// As systemd writes a span: `1min`.
    Span(&'static str),
    /// As long as a person at the console takes to type: no limit.
    APerson,
    /// Until the program says it is ready, whatever it waits for first: no
    /// limit, for a unit whose wait no span bounds -- the keyring handed its
    /// passphrase by the hypervisor or the TPM, which waits for the runtime
    /// vault's pool beside the derivation of its key, and the early key,
    /// which stops the machine where it fails; k3s, whose start ends once its cluster answers, which takes as
    /// long as too few of the other members are there, and which, stopped
    /// at a time, would only start over (decision 0148).
    ItsReadiness,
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
    /// restore (Q-300), a version written or fallen back to (decisions 0067
    /// and 0098). Only a oneshot started on a condition of systemd's alone,
    /// which a unit that decided left for it, with no command at all but
    /// the updater's restart ([`Root::Restart`], M9.63), which decides when
    /// and never whether -- it ends in success at the moment the machine
    /// starts again alone, and fails at every other end: any end of a
    /// command but a failure -- an `ExecCondition=` that skips among them --
    /// is a success, and would start the machine again whatever it said,
    /// where a condition of systemd's does not start the unit at all
    /// (measurement 0234, systemd 257).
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

/// What a condition checks, `value`, as the unit says it: a `%` the value
/// holds doubled, so that systemd reads it as it is and no specifier.
fn literal(value: &str) -> String {
    value.replace('%', "%%")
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
    /// As [`Failing::Said`], and the updater's fallback started
    /// (`OnFailure=` it): a version on trial starts the version before, and
    /// one marked good runs on (decisions 0067, 0078) -- for a unit whose
    /// failure leaves the base serving and only what needs it down: the
    /// vault that does not open (decision 0152 §7).
    FallsBack,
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
    /// As `Notify`, and stopped once nothing that needs it runs
    /// (`StopWhenUnneeded=`), its start alone bounded (`TimeoutStartSec=`):
    /// what it holds for another until that one takes it over -- a GPU's
    /// render node, open until the session's compositor has the card --
    /// let go as soon as that one has ended for good, however it ended.
    Holding,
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
/// and never with the network, and with a local socket only where its case
/// says why ([`install`] refuses any other): systemd and D-Bus take any
/// process of root's for an administrator, whatever its capabilities.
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
/// any family -- root reaching `/run/systemd/private` or D-Bus is root --
/// but a local one where its case answers or asks over one -- and, for
/// the USB admission service alone, the kernel's device announcements on
/// netlink beside its local ones, in a network namespace of its own -- and
/// never the network (`Root::sockets`).
///
/// And it signals nobody: each process it runs is the first of a PID
/// namespace of its own (`PrivatePIDs=yes`, systemd 257). `kill(2)` lets a
/// process signal every one whose real or saved uid is its own, capability
/// or none -- for root, the keyring, journald and PID 1, which takes
/// `SIGINT` for the console's three keys and reboots. In its own namespace
/// `kill(-1)` reaches nothing and no other process has a number. A user of
/// the moment and a service account of its own share their uid with nobody,
/// so against `kill(-1)` the namespace is root's alone -- an account's unit
/// has one where it is asked for what else it hides ([`Pids::Own`]): as the
/// first of one, a program is given
/// no signal it has no handler for, which would change how a service that
/// keeps running is stopped -- so root runs only what runs to its end, but
/// the one case that handles its own stop (`Root::handles_its_stop`). The
/// cases that tell who asks them by the asking process's number -- the
/// keyring and systemd's password agent -- cannot see the machine's
/// processes from a namespace of their own: they run among them, keep
/// running, and say why in their unit (`Root::shares_processes`), which
/// the build's audit reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Root {
    /// What makes a pool or a dataset (decision 0054, Q-370). ZFS gives the
    /// root directory of a filesystem it makes to the user that made it, and
    /// mounts nothing for a user but `root`: made by a user of the moment,
    /// `/srv/home` or the runtime vault's directory would belong to a uid
    /// systemd hands to the next service it starts.
    Storage,
    /// What removes the journal's files once `retention.security_evidence` has passed by
    /// the clock the time service set (decision 0295): journald's
    /// directories are root's, which systemd's own rule of `tmpfiles.d`
    /// gives them, and a file is removed only by who may write its
    /// directory -- a user of the moment could not, and one granted that
    /// would be the uid the next service is given.
    JournalRetention,
    /// What keeps a machine's SSH host key sealed to its TPM on the ESP --
    /// its directory made, the key opened and sealed (decision 0065): the key
    /// and its sealed copy are root's; `systemd-creds` works as root alone.
    HostKey,
    /// The keyring, which opens the vault at boot and holds it (Q-115,
    /// decision 0031): the vault's keys are root's, and NetworkManager,
    /// which asks it for two of them, is root (Q-120). It keeps running, and
    /// it tells who asks it by the unit the asking process runs in, read
    /// from `/proc/<pid>`, the process the kernel names by its pidfd (decision
    /// 0216): so it runs among
    /// the machine's processes, said in its unit, and opens local sockets
    /// alone -- the one it answers on, and the system bus.
    Vault,
    /// The keyring's early half, which opens the key of the first pool's
    /// encrypted datasets before the local filesystems are mounted (Q-399):
    /// as [`Root::Vault`], it holds a key and tells who asks it by
    /// `/proc/<pid>`.
    EarlyKey,
    /// systemd's own agent that asks for a passphrase on the serial line
    /// beside the console (Q-115): it answers the question of a unit of
    /// root's -- the keyring's -- on the socket the question names, and asks
    /// whether the process behind a question is still there by the number
    /// the question gives.
    PasswordAgent,
    /// The updater's units of root's (decisions 0067, 0078, 0097, 0098):
    /// what writes a pushed version into the free slot's partitions and the
    /// ESP, which are root's, says the machine's report from them, keeps the
    /// minimum version and the velocity brake's anchor in the TPM, reads the
    /// firmware's variables, and starts the machine again. Each runs to its
    /// end and opens no socket of its case's: the machine started again
    /// systemd does as one succeeds, the boot loader's variables it reads in
    /// its sandbox, and a connection systemd accepted for it is handed in.
    /// Of `/run` the writer and the reporter see an empty one of their own;
    /// so do the minimum's units, which ask the time service's interface
    /// over a local socket (D-20261224-1329-4) and are shown its socket
    /// alone -- the one case of root's that opens a local socket its case
    /// does not argue (§12b).
    Update,
    /// The updater's restart (M9.63): it decides when the machine starts
    /// again where the updater left a reason to -- at once for a version on
    /// trial, and for a version a push wrote when its maintenance windows or
    /// its person allow, at the version's deadline at the latest -- reading
    /// the version's manifest on the ESP, which is root's, and logind's
    /// sessions, block inhibitors and signals on the system bus. It ends
    /// then, and systemd starts the machine again as its unit succeeds
    /// (`SuccessAction=reboot`): it asks nothing of logind or of systemd's
    /// manager. It runs to its end -- a oneshot, as long as its wait takes
    /// -- in a PID namespace of its own and opens local sockets alone, in a
    /// `/run` of its own that holds the system bus's socket and the reasons,
    /// read-only, and nothing else. What that leaves it, said plainly: on
    /// the system bus root may ask every service, systemd's manager among
    /// them (`StartUnit`, `SetUnitProperties`), as much as on systemd's
    /// private socket; the confinement narrows the way, not what root may
    /// ask there. Its inputs are the machine's own settings, the reasons
    /// its updater left and a manifest an administrator signed.
    Restart,
    /// What keeps the vault's passphrase sealed to the TPM on the ESP -- its
    /// directory made, the passphrase opened before `sysinit.target` and
    /// sealed again in full (decision 0258): the passphrase and its sealed
    /// copy are root's, as the keyring that opens the vault is;
    /// `systemd-creds` works as root alone.
    VaultPassphrase,
    /// What puts every virtual console back on the screen of a desktop
    /// machine, whose kernel line keeps them off it until the compositor
    /// shows the session (decision 0269), where a failure would leave the
    /// firmware's logo standing: emergency and rescue mode, and a session
    /// failed for good. The framebuffer's device is root's until udev
    /// gives it to the video group, and emergency mode runs where the boot
    /// failed -- before udev did, it may be --, where no user of the moment
    /// opens it. The one call it makes asks no capability, and it runs to
    /// its end.
    Consoles,
    /// What gives the kernel at every start a parameter only the running
    /// machine knows -- the ARC's most, a share of its memory, and its host
    /// ID, of its machine ID (decision 0054); the connection table and the
    /// SYN proxy's thresholds, of its memory (measurement 0097): OpenZFS's
    /// parameter is a file of root's, as are the host ID's file OpenZFS reads
    /// and the files of the image's that `systemd-sysctl` and the ruleset
    /// read, each written in place. None asks a capability of root -- the
    /// file is the kernel's grant, root's to write -- so the unit holds none,
    /// and may write those files and nothing else.
    KernelParameters,
    /// What lays a site's cluster's authorities down where k3s finds them
    /// (decision 0148): k3s, which is root, reads them beside the data it
    /// keeps, and nobody else may -- made by a user of the moment they
    /// would belong to a uid systemd hands the next service, which could
    /// then sign a certificate the API server takes for any of its users.
    ClusterAuthorities,
    /// k3s, the container host of a member of a site's cluster (decision
    /// 0148, Q-550): the one case of root that keeps running, reaches the
    /// network and shares the machine's process numbers -- the kubelet and
    /// containerd start every container's processes, and signal and wait
    /// for them, by them -- held to [`Exception::ContainerHost`], and
    /// refused without it.
    ContainerHost,
    /// The USB admission service, `atomos-hotplug serve` (decision 0310;
    /// the coordinator, 2026-12-24 03:21): the kernel's switches of which
    /// USB device and interface gets a driver -- each device's and
    /// interface's `authorized`, each controller's defaults, the bus's
    /// `drivers_probe` -- are files of root's, mode 0644 or 0200, which the
    /// kernel checks by owner and no capability. So it runs as root with
    /// no capability at all and no device: ownership is the one thing it
    /// needs root for. It hears the kernel announce a device on the
    /// uevent netlink socket, received only, which is the kernel's and no
    /// network, and whether a person is present from logind on the system
    /// bus: `AF_NETLINK` and `AF_UNIX`, in a network namespace of its own,
    /// which the kernel's announcements reach since Linux 4.18 (the
    /// coordinator, 2026-12-24 10:05). It keeps running as the
    /// first of a PID namespace of its own, because it handles `SIGTERM`
    /// itself, read from a signalfd (`Root::handles_its_stop`). Of
    /// `/sys` it may write `/sys/devices` and the probe, which its unit
    /// cannot name more narrowly before the machine's controllers are
    /// known; the program confines itself further, by Landlock, to the
    /// controllers it finds, the probe and its runtime directory
    /// (`Root::calls`). Below a controller that grants what drivers make
    /// below a USB device as well, which Landlock cannot narrow below a
    /// directory: a SCSI device's `delete`, `rescan` and `state`, a block
    /// device's `queue/*`, an input device's `inhibited`, an LED's
    /// `brightness` and `trigger` -- more than `authorized` gives, each
    /// named in decision 0310's table of what stays writable.
    Peripherals,
    /// What opens every USB gate where the admission service could not run,
    /// `atomos-hotplug open` (decision 0310, "What opens the gates"),
    /// started by systemd once the service failed for good: it writes the
    /// same switches of root's, and `usbcore`'s default for devices to come,
    /// with no capability, no socket and no device, confined as the
    /// service is, and runs to its end.
    PeripheralsOpening,
}

impl Root {
    /// Why it needs the machine's process numbers -- no PID namespace of its
    /// own -- said in its unit as [`atomos_config::accounts::MACHINE_PIDS`],
    /// which the build's audit reads; `None` for a case that runs each
    /// process the first of a namespace of its own.
    pub(super) fn shares_processes(self) -> Option<&'static str> {
        match self {
            Self::Vault => Some(
                "it reads which unit asks it from /proc/<pid>, the process the kernel names by \
                 its pidfd",
            ),
            Self::EarlyKey => Some(
                "it reads which unit asks it for the early key from /proc/<pid>, the process \
                 the kernel names by its pidfd",
            ),
            Self::PasswordAgent => Some(
                "it asks whether the process behind a question is still there, by the number \
                 the question gives",
            ),
            Self::ContainerHost => Some(
                "it starts every container's processes, and signals and waits for them by their \
                 numbers",
            ),
            Self::Storage
            | Self::JournalRetention
            | Self::HostKey
            | Self::Update
            | Self::Restart
            | Self::VaultPassphrase
            | Self::Consoles
            | Self::KernelParameters
            | Self::ClusterAuthorities
            | Self::Peripherals
            | Self::PeripheralsOpening => None,
        }
    }

    /// What it may reach beside nothing: local sockets alone (`AF_UNIX`),
    /// for a case that answers or asks over one; the kernel's announcements
    /// and local sockets, for the admission service. Never the network.
    pub(super) fn sockets(self) -> Option<Network> {
        match self {
            Self::Vault | Self::EarlyKey | Self::PasswordAgent | Self::Restart => {
                Some(Network::Unix)
            }
            Self::Peripherals => Some(Network::KernelAndUnix),
            // The container host reaches the network by its exception, and
            // by nothing of its case (Q-550).
            Self::Storage
            | Self::JournalRetention
            | Self::HostKey
            | Self::Update
            | Self::VaultPassphrase
            | Self::Consoles
            | Self::KernelParameters
            | Self::ClusterAuthorities
            | Self::ContainerHost
            | Self::PeripheralsOpening => None,
        }
    }

    /// Whether it keeps running as the first of a PID namespace of its own,
    /// which no signal reaches that it has no handler for: a program that
    /// reads systemd's `SIGTERM` itself, and is stopped by it. The one root
    /// unit that keeps running among none of the machine's processes
    /// (§12b).
    pub(super) fn handles_its_stop(self) -> bool {
        matches!(self, Self::Peripherals)
    }

    /// Whether it reads the kernel's module tables under `/usr/lib/modules`,
    /// which `ProtectKernelModules=` would hide: the admission service, which
    /// tells by them which driver's family would take an interface.
    pub(super) fn reads_the_module_tables(self) -> bool {
        matches!(self, Self::Peripherals)
    }

    /// Whether it holds no capability and no device: what its case argues
    /// it needs root for is ownership alone.
    pub(super) fn holds_nothing(self) -> bool {
        matches!(self, Self::Peripherals | Self::PeripheralsOpening)
    }

    /// The system calls beyond the baseline's set it makes: the three of
    /// Landlock, which narrow what the program may write below what its
    /// unit can name, and lift nothing (`@sandbox`'s, without `seccomp`).
    pub(super) fn calls(self) -> &'static [&'static str] {
        match self {
            Self::Peripherals | Self::PeripheralsOpening => &[
                "landlock_create_ruleset",
                "landlock_add_rule",
                "landlock_restrict_self",
            ],
            Self::Storage
            | Self::JournalRetention
            | Self::HostKey
            | Self::Vault
            | Self::EarlyKey
            | Self::PasswordAgent
            | Self::Update
            | Self::Restart
            | Self::VaultPassphrase
            | Self::Consoles
            | Self::KernelParameters
            | Self::ClusterAuthorities
            | Self::ContainerHost => &[],
        }
    }

    /// Why, in the unit, for whoever reads it there.
    fn because(self) -> &'static str {
        match self {
            Self::Vault => {
                "opens the machine's vault and holds its keys, which are root's, and answers \
                 NetworkManager, which is root"
            }
            Self::EarlyKey => {
                "opens the early key of the first pool's encrypted datasets, which is root's, \
                 before the local filesystems are mounted"
            }
            Self::PasswordAgent => {
                "answers a question for a passphrase of a unit of root's, on the socket the \
                 question names"
            }
            Self::Update => {
                "keeps the machine's versions: the slots' partitions, the ESP, the TPM and the \
                 firmware's variables are root's"
            }
            Self::Restart => {
                "decides when the machine starts again into the version written: reads its \
                 manifest on the ESP, which is root's, and logind's sessions and inhibitors on \
                 the system bus, where root may ask every service, systemd's manager among them"
            }
            Self::Storage => {
                "makes pools and datasets, whose root directories ZFS gives to the user that \
                 makes them: they are root's, never a user's of the moment, whose uid the next \
                 service is given"
            }
            Self::JournalRetention => {
                "removes the journal's files once the security evidence's period has passed, from journald's \
                 directories, which are root's: never a user's of the moment, whose uid the next \
                 service is given"
            }
            Self::HostKey => {
                "keeps the machine's SSH host key sealed to its TPM, on the ESP: the key and its \
                 sealed copy are root's, never a user's of the moment, whose uid the next service \
                 is given"
            }
            Self::VaultPassphrase => {
                "keeps the passphrase of the machine's vault sealed to its TPM, on the ESP: the \
                 passphrase and its sealed copy are root's, as the keyring's, never a user's of \
                 the moment, whose uid the next service is given"
            }
            Self::Consoles => {
                "puts the consoles back on the screen where a failure would leave the \
                 firmware's logo there: the framebuffer's device is root's until udev gives it \
                 to its group, which a failed boot may not have reached"
            }
            Self::KernelParameters => {
                "gives the kernel a parameter only the running machine knows: what it writes -- \
                 a module's parameter, or files OpenZFS, systemd-sysctl and the ruleset read -- \
                 is root's, and none asks a capability"
            }
            Self::ClusterAuthorities => {
                "lays the cluster's authorities down, which k3s reads and nobody else may: \
                 root's, never a user's of the moment, whose uid the next service is given"
            }
            Self::ContainerHost => {
                "is k3s, which starts every container of the machine's and is root to make \
                 each one's namespaces, mounts and control groups (Q-550)"
            }
            Self::Peripherals => {
                "decides which USB device and interface gets a driver: the kernel's switches \
                 are files of root's, which it writes with no capability; it hears the kernel \
                 announce devices on netlink, received only, and logind on the system bus, and \
                 handles its own stop; below the USB controllers it may also write what drivers \
                 make there -- a USB disk's delete, rescan and state, a block device's queue, an \
                 input device's inhibited, an LED's brightness and trigger"
            }
            Self::PeripheralsOpening => {
                "opens every USB gate where the admission service could not run: the kernel's \
                 switches are files of root's, which it writes with no capability"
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
    /// The grant of realtime scheduling to another user's thread (decision
    /// 0253): `RestrictRealtime=` refuses a realtime policy in every
    /// `sched_setscheduler(2)` of the unit's, whoever's thread it names, and
    /// setting one is the service's work; and the caller's
    /// `/proc/<pid>/limits` and `/proc/<pid>/task`, which say that it
    /// bounded its realtime time and that the thread is its own, are
    /// hidden by `ProtectProc=invisible`, as every other user's process is.
    /// Both are lifted, `ProcSubset=pid` kept; nothing else.
    RealtimeGrant,
    /// k3s, the container host of a member of a site's cluster (decision
    /// 0148, Q-550). It makes every container's namespaces, mounts, control
    /// groups, interfaces and rules, loads the kernel's modules for them
    /// and sets what the kubelet asks of the kernel, and runs what each
    /// container is: no directive of the baseline is one a container's
    /// runtime lives under, so every one is lifted -- the confinement is the
    /// containers' own, each in namespaces, a control group and a system
    /// call filter of the runtime's, and held to Kubernetes's restricted
    /// standard but where a namespace is labelled otherwise. `NoNewPrivileges`
    /// too: every process the unit starts inherits it, and `KubeVirt`'s
    /// components need what it takes away -- a privileged handler, a
    /// launcher's file capabilities (decision 0148, granted under Q-550).
    /// And systemd is told that the unit's control groups are
    /// k3s's to divide (`Delegate=yes`), that what it started outlives a
    /// restart of it (`KillMode=process`), that its start waits as long as
    /// its cluster takes to answer (`TimeoutStartSec=infinity`), and how
    /// much it may open and start. The case k3s's own unit is written for,
    /// as k3s ships it.
    ContainerHost,
}

impl Exception {
    /// Whether one baseline directive is lifted for this case.
    fn lifts(self, directive: &str) -> bool {
        match self {
            // It compiles while it runs, and it reads what processor and how
            // much memory the machine has, which /proc says beside the
            // processes.
            Self::Browser => matches!(directive, "MemoryDenyWriteExecute" | "ProcSubset"),
            // The realtime policies it sets, and the other users' processes
            // it reads of.
            Self::RealtimeGrant => matches!(directive, "RestrictRealtime" | "ProtectProc"),
            Self::PacketFilter | Self::PacketFilterTable => false,
            // Every one, `NoNewPrivileges` with them: each container is
            // held to it by its own admission (`allowPrivilegeEscalation:
            // false` under the restricted standard), not by its host.
            Self::ContainerHost => true,
        }
    }

    /// System calls beyond the baseline's set this case makes.
    fn calls(self) -> &'static [&'static str] {
        match self {
            // Its sandbox shuts each page's process out of the file system by
            // changing its root to an empty directory.
            Self::Browser => &["chroot"],
            Self::RealtimeGrant | Self::ContainerHost => &[],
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
            Self::RealtimeGrant => "grants realtime scheduling to a thread of the compositor's or \
                                    the sound server's of the person at the screen (decision \
                                    0253), and therefore has RestrictRealtime lifted, because \
                                    setting another user's thread's realtime policy is what it \
                                    does; and ProtectProc lifted, because it reads the caller's \
                                    /proc/<pid>/limits and /proc/<pid>/task, which another \
                                    user's process hides; ProcSubset=pid stays"
                .to_owned(),
            Self::ContainerHost => "is k3s, the container host of a member of the site's \
                                    cluster (decision 0148), under the exception granted under \
                                    Q-550 (CONTRIBUTING §15.17), and therefore has every \
                                    directive of the baseline lifted, `NoNewPrivileges` too: it \
                                    makes each container's namespaces, mounts, control groups, \
                                    interfaces and rules and runs what the container is, which \
                                    is confined by its own namespaces, control group and system \
                                    call filter and held to Kubernetes's restricted standard \
                                    where its namespace is not labelled otherwise"
                .to_owned(),
        }
    }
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
    /// At once, by `SIGKILL` (`KillSignal=SIGKILL`): for the first process
    /// of a PID namespace of its own, which takes no signal it has no
    /// handler for but that one -- what a stop cuts short, a power cut
    /// could, and its next run tidies -- rather than after a minute and a
    /// half.
    AtOnce,
    /// Within seconds: `SIGTERM`, and `SIGKILL` to what is left five seconds
    /// after (`TimeoutStopSec=5s`), not a minute and a half. For a program
    /// that is the first of a PID namespace of its own ([`Pids::Own`]) and
    /// may handle `SIGTERM` -- which then reaches it, as nothing else but
    /// `SIGKILL` does -- and whose stop stands between a screen and the next
    /// start: a kiosk's program, stopped with its compositor.
    WithinSeconds,
}

/// What happens when a service stops.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Restart {
    /// Never. For something that is meant to run once.
    Never,
    /// Never, and never started a second time in a boot -- by its socket's
    /// next connection no more than by a restart: one start a boot
    /// (`StartLimitIntervalSec=infinity`, `StartLimitBurst=1`), which only
    /// an administrator lifts, by hand (`systemctl reset-failed`). For a
    /// service whose bounds live in its process and would be granted anew
    /// by another start -- the time service's steerer, which grants one
    /// step a boot, before the clock is set, and knows whether it did
    /// (decision 0207).
    OnceABoot,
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
    /// Whenever it stops, however it stopped, after a wait that grows from
    /// the first to the last ([`Recovery`]) -- and never given up: no start
    /// limit (`StartLimitIntervalSec=0`). For what is to be on the screen
    /// whatever ended it -- a kiosk, which whoever walks past finds empty
    /// otherwise -- and whose crash loop must not take the processor. systemd
    /// counts the restarts for as long as the unit is not stopped, never
    /// from its last stable run: once it has ended `steps` times, every
    /// later end waits `last`, which is to be short.
    Persisting(Recovery),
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
    /// Take capabilities out of its own bounding set: what a daemon that
    /// starts as root and drops to another user keeping none of root's
    /// power needs beside [`Capability::SwitchUser`] (systemd's own
    /// `drop_privileges`, which `systemd-coredump` calls for every crash).
    DropCapabilities,
    /// Set the clock: what keeping it is. Its unit is written without
    /// `ProtectClock=`, which would take it away again, and with the calls
    /// that set the clock (`@clock`), which `@system-service` leaves out;
    /// the real-time clock's device stays closed to it.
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
    /// Set any thread's scheduling, a realtime policy among it, whoever's
    /// it is: what the grant of realtime scheduling holds, and nothing else
    /// (decision 0253).
    RaisePriority,
    /// Set a timer that wakes the machine from suspend
    /// (`CLOCK_BOOTTIME_ALARM`): what the broker of a person's alarm holds,
    /// and nothing else (decision 0138). Its unit is written without
    /// `ProtectClock=`, which would take it away again; the clock stays
    /// closed to it by the system calls and devices it is given.
    WakeAlarm,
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
    /// The PTP hardware clocks, to read: on a virtual machine whose
    /// hypervisor is KVM, the host's clock, `/dev/ptp_kvm` -- granted by
    /// its class, as udev names the device only once its driver loaded,
    /// after systemd read a path it would have been granted by.
    PtpClocks,
    /// One update slot of the disk the machine started from, by the name
    /// udev links it under ([`atomos_config::schema::update::SLOT_LINKS`]):
    /// its root's partition and its verity's, and nothing else of the disk
    /// -- not the other slot, nor the disk's table, which no update writes
    /// (decision 0098).
    Slot(&'static str),
    /// `/dev/ttyS0`: the first serial line, which a passphrase is asked on
    /// beside the console.
    SerialLine,
    /// `/dev/fb0`, to write: the first framebuffer, which the virtual
    /// consoles are put back on (decision 0269) -- the one call asked of
    /// it, `FBIOPUT_CON2FBMAP`, needs no more of it.
    Framebuffer,
}

impl Device {
    /// What the unit says, path and access: a line of `DeviceAllow=` each.
    fn directives(self) -> Vec<String> {
        let fixed: &[&str] = match self {
            Self::Tunnel => &["/dev/net/tun rw"],
            Self::Virtualisation => &["/dev/kvm rw"],
            Self::Tpm => &["/dev/tpmrm0 rw"],
            Self::GraphicsCompute => &["/dev/dri/renderD128 rw"],
            Self::Zfs => &["/dev/zfs rw"],
            Self::Disks => &["block-sd rw", "block-virtblk rw", "block-blkext rw"],
            Self::PtpClocks => &["char-ptp r"],
            Self::SerialLine => &["/dev/ttyS0 rw"],
            Self::Framebuffer => &["/dev/fb0 w"],
            Self::Slot(slot) => {
                let links = atomos_config::schema::update::SLOT_LINKS;
                return vec![
                    format!("{links}/{slot} rw"),
                    format!("{links}/{slot}-verity rw"),
                ];
            }
        };
        fixed.iter().map(|line| (*line).to_owned()).collect()
    }
}

/// A group of system calls a service is refused by name.
///
/// The baseline's `@system-service` is a list of what a service may make;
/// refusing a group by name says so in the unit -- one beyond the list, as
/// `@mount` is, beyond doubt, and one in it taken out -- a line a drop-in
/// that grants it has to come after. A closed list, as devices are (§12).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum SystemCalls {
    /// `@mount`: mounting a filesystem and taking it away again. Refused to
    /// the backup's units that reach the network, though a receive takes
    /// ZFS's delegated power to mount (Q-454).
    Mount,
    /// `@privileged`: what needs a capability -- changing users or groups,
    /// the clock, the swap, loading a module, `bpf` -- refused to a service
    /// that was granted none: the keyring's, a service of root's that holds
    /// keys, and the reflector of multicast DNS and SSDP, which parses what
    /// every client of a network sends (network-isolation research section
    /// 5.2), so that no such call is even made.
    Privileged,
    /// `@resources`: changing what the kernel grants a process -- its
    /// limits, its priority, its memory's placement -- refused likewise.
    Resources,
}

impl SystemCalls {
    /// The group, as systemd names it.
    fn group(self) -> &'static str {
        match self {
            Self::Mount => "@mount",
            Self::Privileged => "@privileged",
            Self::Resources => "@resources",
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
    /// Whether what is under `/run` is its own alone to enter
    /// (`RuntimeDirectoryMode=0700`) rather than everybody's: where it
    /// keeps what nobody else may list. Never beside a [`GroupAccess`] other
    /// than none.
    pub private_runtime: bool,
    /// Who may enter what it keeps under `/var/lib`: everybody, by
    /// default, or the service alone. Never its own alone beside a
    /// [`GroupAccess`] other than none.
    pub state_entered: Entered,
    /// Under `/etc`, read-only to the service.
    pub configuration: Vec<String>,
    /// What the members of its group may do with what it keeps and leaves
    /// ([`GroupAccess`]): nothing beyond the baseline, by default.
    pub group_access: GroupAccess,
}

/// Who may enter a service's state directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Entered {
    /// Everybody, as systemd makes it (`StateDirectoryMode=0755`): what is
    /// in it is kept from others by its files' own modes, the baseline's
    /// `UMask=0077`.
    #[default]
    Everybody,
    /// The service alone (`StateDirectoryMode=0700`): where others write
    /// files it reads, which their writer's modes would leave readable --
    /// the print service's directory, which root hands it -- and where even
    /// the names of what it keeps are nobody else's.
    OwnAlone,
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
    /// Connect to a socket it serves under `/run`: its runtime directory its
    /// group's to enter (`RuntimeDirectoryMode=0750`), every file it makes
    /// still its own alone (`UMask=0077`), and the socket made its group's
    /// to write -- which `connect(2)` asks -- by the program itself. For a
    /// service whose clients run as other accounts, in its group: a kiosk's
    /// compositor, and the program it shows; Unbound, and the names of the
    /// leases and the threat feeds' loader, which drive it.
    Connect,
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
    /// Whether none of its memory may leave it -- neither for a swap device
    /// nor the kernel's compressed cache of one (`MemorySwapMax=0`,
    /// `MemoryZSwapMax=0`), nor as a core dump when it crashes
    /// (`LimitCORE=0`): for a service whose memory holds a secret, which a
    /// page swapped out or a dump written would leave on a device root
    /// reads.
    pub unswapped: bool,
    /// Whether the out-of-memory killer passes it over
    /// (`OOMScoreAdjust=-1000`): for a service whose end would open what it
    /// guards -- the USB admission service, whose failure for good opens
    /// every gate (decision 0310) -- so that no person's process can end it
    /// by filling the memory. Its own memory stays bounded by its ceiling.
    pub spared: bool,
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
            layer: Layer::Workload,
            restart: Restart::OnFailure,
            watchdog: None,
            kept_descriptors: None,
            stopped: Stopped::AsAnything,
            working_directory: None,
            environment: BTreeMap::new(),
            environment_file: None,
            credentials: Vec::new(),
            optional_credentials: Vec::new(),
            network: Network::None,
            netlink: false,
            capabilities: Vec::new(),
            clock: ClockAccess::Closed,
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
            upholds: Vec::new(),
            requires: Vec::new(),
            bound_to: Vec::new(),
            part_of: Vec::new(),
            reloaded_with: Vec::new(),
            on_failure: Vec::new(),
            mounts: Vec::new(),
            conditions: Vec::new(),
            standard_error: Output::Journal,
            wanted_by: Vec::new(),
            exception: None,
            session: None,
            person_bus: None,
            listening: None,
            accepting: None,
            serving: None,
            commands: Vec::new(),
            run_if: Vec::new(),
            imported_credentials: Vec::new(),
            boot_in: None,
            own_run: None,
            dev: DevSeen::AsItsDevicesAllow,
            pids: Pids::Machine,
            refused_status: None,
            start_patience: None,
            starts: Starts::Limited,
            then_starts: None,
            early: false,
            failing: Failing::Said,
            succeeding: Succeeding::Said,
            mounting: Mounting::Never,
            slice: None,
            oom_score_adjust: None,
            persons_own: None,
        }
    }

    /// The program to run.
    #[must_use]
    pub fn running(mut self, argv: &[&str]) -> Self {
        self.start = argv.iter().map(|part| (*part).to_owned()).collect();
        self
    }

    /// The layer it stands in ([`Service::layer`]).
    #[must_use]
    pub fn in_layer(mut self, layer: Layer) -> Self {
        self.layer = layer;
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
            Self::DropCapabilities => "CAP_SETPCAP",
            Self::SetClock => "CAP_SYS_TIME",
            Self::OverridePermissions => "CAP_DAC_OVERRIDE",
            Self::SignalOthers => "CAP_KILL",
            Self::WriteAudit => "CAP_AUDIT_WRITE",
            Self::Administer => "CAP_SYS_ADMIN",
            Self::ReachHardware => "CAP_SYS_RAWIO",
            Self::ReadEverything => "CAP_DAC_READ_SEARCH",
            Self::LoadPrograms => "CAP_BPF",
            Self::WakeAlarm => "CAP_WAKE_ALARM",
            Self::RaisePriority => "CAP_SYS_NICE",
        }
    }
}

impl Kind {
    fn directive(self) -> &'static str {
        match self {
            Self::Simple => "simple",
            Self::Exec => "exec",
            Self::Oneshot | Self::Standing | Self::Held => "oneshot",
            Self::Notify | Self::Holding => "notify",
            Self::Forking => "forking",
        }
    }
}

impl Restart {
    fn directive(self) -> &'static str {
        match self {
            // A backoff starts it again on its status alone, which
            // `RestartForceExitStatus=` says beside `Restart=no`.
            Self::Never | Self::OnceABoot | Self::Backing(_) => "no",
            Self::Always | Self::Persisting(_) => "always",
            Self::OnFailure | Self::Recovering(_) => "on-failure",
        }
    }
}

/// The target an [`Service::early`] service conflicts with and is ordered
/// before, as systemd's default dependencies would say it
/// (`systemd.special(7)`, `shutdown.target`): a shutdown ends it if it runs
/// and cancels it if it is still to start, so that none starts while the
/// machine stops -- the filesystems it needs already being unmounted.
const SHUTDOWN: &str = "shutdown.target";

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
    match service.failing {
        Failing::Said => {}
        Failing::Halts => {
            let _ = writeln!(out, "FailureAction=halt");
        }
        Failing::FallsBack => {
            let _ = writeln!(out, "OnFailure={}", atomos_config::schema::update::FALLBACK);
        }
    }
    if service.succeeding == Succeeding::Restarts {
        let _ = writeln!(out, "SuccessAction=reboot");
    }
    if matches!(service.kind, Kind::Held | Kind::Holding) {
        let _ = writeln!(out, "StopWhenUnneeded=yes");
    }
    if service.starts == Starts::Unlimited
        || matches!(
            service.restart,
            Restart::Recovering(_) | Restart::Persisting(_)
        )
    {
        let _ = writeln!(out, "StartLimitIntervalSec=0");
    }
    if service.restart == Restart::OnceABoot {
        let _ = writeln!(out, "StartLimitIntervalSec=infinity\nStartLimitBurst=1");
    }
    if let Some(then) = &service.then_starts {
        let _ = writeln!(out, "OnSuccess={then}.service");
    }
    let shutdown: Vec<String> = if service.early {
        vec![SHUTDOWN.to_owned()]
    } else {
        Vec::new()
    };
    let before: Vec<String> = service.before.iter().chain(&shutdown).cloned().collect();
    for (directive, units) in [
        ("Requires", &service.requires),
        ("Conflicts", &shutdown),
        ("BindsTo", &service.bound_to),
        ("PartOf", &service.part_of),
        ("ReloadPropagatedFrom", &service.reloaded_with),
        ("Wants", &service.wants),
        ("Upholds", &service.upholds),
        ("After", &service.after),
        ("Before", &before),
        ("RequiresMountsFor", &service.mounts),
        ("OnFailure", &service.on_failure),
    ] {
        if !units.is_empty() {
            let _ = writeln!(out, "{directive}={}", units.join(" "));
        }
    }
    for (directive, value) in &service.conditions {
        let _ = writeln!(out, "{directive}={}", literal(value));
    }
    if service.listening.is_some() || service.serving.is_some() {
        // Its socket unit, which hands it its sockets.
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
    if service.directories.private_runtime {
        let _ = writeln!(out, "RuntimeDirectoryMode=0700");
    }
    if service.directories.state_entered == Entered::OwnAlone {
        let _ = writeln!(out, "StateDirectoryMode=0700");
    }
    match service.directories.group_access {
        GroupAccess::None => {}
        GroupAccess::Read => {
            let _ = writeln!(out, "StateDirectoryMode=0750\nRuntimeDirectoryMode=0750");
        }
        GroupAccess::RuntimeRequests => {
            let _ = writeln!(out, "RuntimeDirectoryMode=0770");
        }
        GroupAccess::Connect => {
            let _ = writeln!(out, "RuntimeDirectoryMode=0750");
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
    if let Some(accepting) = &service.accepting {
        accepting.streams(out, to_console);
    }
}

/// The commands of `[Service]`, in the order systemd runs them: before
/// the start, the start, after it, after the stop -- and the one a reload
/// runs.
fn commands(out: &mut String, service: &Service) {
    for condition in &service.run_if {
        out.push_str(&condition.said("ExecCondition"));
    }
    for before in &service.start_before {
        let _ = writeln!(out, "ExecStartPre={}", command_line(before));
    }
    if !service.start.is_empty() {
        let _ = writeln!(out, "ExecStart={}", command_line(&service.start));
    }
    for step in &service.commands {
        out.push_str(&step.said("ExecStart"));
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

/// How the service is started again ([`Service::restart`]), and what a
/// failure for good starts.
fn restarts(out: &mut String, service: &Service) {
    let _ = writeln!(out, "Restart={}", service.restart.directive());
    // What fails for good alone starts [`Service::on_failure`]: a crash a
    // restart answers passes no failed state (`RestartMode=direct`), and
    // so starts none of them.
    if !service.on_failure.is_empty() && !matches!(service.restart, Restart::Never) {
        let _ = writeln!(out, "RestartMode=direct");
    }
    let waits = match service.restart {
        Restart::Backing(backoff) => {
            let _ = writeln!(out, "RestartForceExitStatus={}", backoff.status);
            Some((backoff.first, backoff.steps, backoff.last))
        }
        Restart::Recovering(recovery) | Restart::Persisting(recovery) => {
            Some((recovery.first, recovery.steps, recovery.last))
        }
        Restart::Never | Restart::OnceABoot | Restart::Always | Restart::OnFailure => None,
    };
    if let Some((first, steps, last)) = waits {
        let _ = writeln!(out, "RestartSec={first}");
        let _ = writeln!(out, "RestartSteps={steps}");
        let _ = writeln!(out, "RestartMaxDelaySec={last}");
    }
}

/// The part of `[Service]` the caller described, and its layer's slice,
/// which protects the base or bounds it (decision 0152).
fn what_it_does(out: &mut String, service: &Service) {
    let _ = writeln!(out, "\n[Service]");
    let _ = writeln!(out, "Type={}", service.kind.directive());
    let slice = service.slice.as_deref().unwrap_or(service.layer.slice());
    let _ = writeln!(out, "Slice={slice}");
    streams(out, service);
    if matches!(service.kind, Kind::Standing | Kind::Held) {
        let _ = writeln!(out, "RemainAfterExit=yes");
    }
    commands(out, service);
    restarts(out, service);
    if let Some(watchdog) = &service.watchdog {
        let _ = writeln!(out, "WatchdogSec={watchdog}");
    }
    if let Some(kept) = service.kept_descriptors {
        let _ = writeln!(out, "FileDescriptorStoreMax={kept}");
        // Written whatever the kind: the store is told by the main process
        // alone, said where it is kept, not left to a kind's default.
        let _ = writeln!(out, "NotifyAccess=main");
    }
    let stopping: &[&str] = match service.stopped {
        Stopped::AsAnything => &[],
        Stopped::AsAnSshAgent => &["SuccessExitStatus=2"],
        Stopped::AtOnce => &["KillSignal=SIGKILL"],
        Stopped::WithinSeconds => &["TimeoutStopSec=5s"],
    };
    for line in stopping {
        let _ = writeln!(out, "{line}");
    }
    if let Some(status) = service.refused_status {
        let _ = writeln!(out, "SuccessExitStatus={status}");
    }
    if let Some(patience) = service.start_patience {
        let span = match patience {
            Patience::Span(span) => span,
            Patience::APerson | Patience::ItsReadiness => "infinity",
        };
        let _ = writeln!(out, "TimeoutStartSec={span}");
    }

    who(out, service);
    if let Some(weight) = service.oom_score_adjust {
        let _ = writeln!(out, "OOMScoreAdjust={weight}");
    }
    if !service.groups.is_empty() {
        let _ = writeln!(out, "SupplementaryGroups={}", service.groups.join(" "));
    }
    if let Some(session) = &service.session {
        session_on_its_console(out, session, service.directories.group_access);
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
    if let Some(file) = &service.environment_file {
        let _ = writeln!(out, "EnvironmentFile={}", file.replace('%', "%%"));
    }
    for (name, source) in &service.credentials {
        let _ = writeln!(out, "LoadCredential={name}:{}", source.replace('%', "%%"));
    }
    for name in &service.optional_credentials {
        let _ = writeln!(out, "SetCredential={name}:");
    }
    for name in &service.imported_credentials {
        let _ = writeln!(out, "ImportCredential={name}");
    }
    if let Some(name) = &service.boot_in {
        // The boot's identifier, which systemd puts in as it loads the unit.
        let _ = writeln!(out, "Environment={name}=%b");
    }
    if let (Some(own), Some(at)) = (&service.persons_own, own_runtime(service)) {
        for (name, value) in own.environment(&at) {
            let _ = writeln!(
                out,
                "Environment={}",
                quoted(&format!("{name}={value}"), false)
            );
        }
    }

    directories(out, service);
    what_it_sees(out, service);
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

/// Who `service` runs as, as its unit says it.
fn who(out: &mut String, service: &Service) {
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
            match service.pids {
                Pids::Machine => {}
                Pids::Own => {
                    let _ = writeln!(out, "PrivatePIDs=yes");
                }
                Pids::Callers(why) => {
                    let _ = writeln!(out, "{MACHINE_PIDS}={why}");
                }
            }
        }
        User::Root(case) => {
            let _ = writeln!(out, "# As root (§12b): this unit {}.", case.because());
            let _ = writeln!(out, "User=root");
            let _ = writeln!(out, "Group=root");
            match case.shares_processes() {
                // Among the machine's processes, and why, where the build's
                // audit reads it.
                Some(why) => {
                    let _ = writeln!(out, "{MACHINE_PIDS}={why}");
                }
                // Each process it runs the first of a PID namespace of its
                // own (§12b): `kill(-1)` from root reaches every process of
                // root's, the keyring and PID 1 among them.
                None => {
                    let _ = writeln!(out, "PrivatePIDs=yes");
                }
            }
        }
    }
}

/// What of the machine's `/run` and `/dev` `service` sees, where it sees
/// less than the baseline leaves it.
fn what_it_sees(out: &mut String, service: &Service) {
    if let Some(shown) = &service.own_run {
        let _ = writeln!(out, "TemporaryFileSystem=/run");
        for path in shown {
            let _ = writeln!(
                out,
                "BindReadOnlyPaths={}{}",
                if path.needed { "" } else { "-" },
                path.path
            );
        }
    }
    if service.dev == DevSeen::ReadOnly {
        let _ = writeln!(out, "BindReadOnlyPaths=/dev");
    }
    if let (Some(own), Some(at)) = (&service.persons_own, own_runtime(service)) {
        for bind in own.binds(&at) {
            let _ = writeln!(out, "{bind}");
        }
    }
}

/// The unit's own runtime directory, `/run/<name>`, where it has one: what
/// a program of a person's session sees the person's own below
/// ([`PersonsOwn`]), whose unit `sayable` holds to exactly one.
fn own_runtime(service: &Service) -> Option<String> {
    service
        .directories
        .runtime
        .first()
        .map(|name| format!("/run/{name}"))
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
        // started -- but for one that holds for another, whose run is as
        // long as the other's need, and only its start is bounded.
        let directive = match kind {
            Kind::Oneshot | Kind::Standing | Kind::Held | Kind::Holding => "TimeoutStartSec",
            Kind::Simple | Kind::Exec | Kind::Notify | Kind::Forking => "RuntimeMaxSec",
        };
        let _ = writeln!(out, "{directive}={time}");
    }
    if let Some(files) = limits.files {
        let _ = writeln!(out, "LimitNOFILE={files}");
    }
    if limits.unswapped {
        let _ = writeln!(out, "MemorySwapMax=0\nMemoryZSwapMax=0\nLimitCORE=0");
    }
    if limits.spared {
        let _ = writeln!(out, "OOMScoreAdjust=-1000");
    }
}

/// A session opened through PAM on its console, which the service holds as
/// its terminal: what logind needs to make the session the console's, and to
/// hand it the screen.
fn session_on_its_console(out: &mut String, session: &Session, group_access: GroupAccess) {
    let tty = format!("tty{}", session.console);
    let _ = writeln!(out, "PAMName={}", session.pam);
    let _ = writeln!(out, "TTYPath=/dev/{tty}");
    for directive in ["TTYReset", "TTYVHangup", "TTYVTDisallocate"] {
        let _ = writeln!(out, "{directive}=yes");
    }
    // It has to be the console's, or it is not the session on the screen.
    let _ = writeln!(out, "StandardInput=tty-fail");
    // What it makes under /run is the account's alone, as a session's runtime
    // directory is -- but where its group is given more, in its directories.
    if group_access == GroupAccess::None {
        let _ = writeln!(out, "RuntimeDirectoryMode=0700");
    }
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
    // PAM sets the session's runtime directory and bus last of all, over
    // the unit's own variables, to the person's under /run/user, which the
    // baseline hides from the session (`ProtectHome=`). systemd takes them
    // out again once PAM's environment is merged, so that the program is
    // told of nothing it cannot reach: its own runtime directory systemd
    // names in `$RUNTIME_DIRECTORY`, and a bus is given on its command line.
    // `UnsetEnvironment=` takes the unit's own `Environment=` of those names
    // with it (systemd.exec(5)), which is why a session's service sets
    // neither (`sayable`).
    let _ = writeln!(out, "UnsetEnvironment={}", SESSION_UNSET.join(" "));
}

/// Why the baseline's `directive` is left out of `service`'s unit, if it
/// is: `ProtectProc=` for one that reads the machine's processes by number,
/// `ProtectClock=` for one granted the clock ([`protect_clock_left_out`]),
/// and `ProtectKernelModules=` for one that reads the kernel's module
/// tables ([`Root::reads_the_module_tables`]).
fn left_out(service: &Service, directive: &str) -> Option<&'static str> {
    match directive {
        // hidepid= hides from a process every one whose capabilities it does
        // not hold (ptrace's access check, proc(5)); a root case with none
        // that reads the machine's processes by number would be shown none
        // of the units that ask it. Its /proc is still the processes alone
        // (ProcSubset=pid).
        "ProtectProc" if sees_the_machine_s_processes(service) => {
            Some("it reads the machine's processes by number, which hidepid= would hide from it.")
        }
        "ProtectClock" => protect_clock_left_out(service),
        // systemd's ProtectKernelModules= makes /usr/lib/modules
        // inaccessible, whose tables tell the admission service which
        // driver's family would take an interface (decision 0310); what
        // else it does holds without it: CAP_SYS_MODULE is outside the
        // bounding set written above, the module calls outside
        // @system-service, and /usr read-only (ProtectSystem=strict).
        "ProtectKernelModules" if reads_the_module_tables(service) => Some(
            "it reads the kernel's module tables, which it would hide; loading a module stays \
             closed to it.",
        ),
        _ => None,
    }
}

/// Whether `service` is one of root's cases that reads the kernel's module
/// tables ([`Root::reads_the_module_tables`]).
fn reads_the_module_tables(service: &Service) -> bool {
    matches!(service.user, User::Root(case) if case.reads_the_module_tables())
}

/// The part of `[Service]` this project decided, and the caller did not.
fn what_was_decided(out: &mut String, service: &Service) {
    let _ = writeln!(out, "\n# Decided by atomos, not by the service (§12).");
    if service.exception == Some(Exception::ContainerHost) {
        container_host::container_host(out);
        excepted(out, Exception::ContainerHost);
        return;
    }
    reaching::reach(out, service);
    serving::what_it_may_be_sent(out, service);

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
    session_and_bus_confined(out, service.session.as_ref(), service.person_bus.as_ref());

    for (directive, value) in BASELINE {
        // An excepted unit is missing exactly the directives its case cannot
        // live with, and the unit says which and why a few lines down.
        if service
            .exception
            .is_some_and(|exception| exception.lifts(directive))
        {
            continue;
        }
        if let Some(why) = left_out(service, directive) {
            let _ = writeln!(out, "# {directive}= left out: {why}");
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
        if *directive == "SystemCallFilter" {
            calls_beyond_the_baseline(out, service);
        }
    }

    if let Some(exception) = service.exception {
        excepted(out, exception);
    }
}

/// What a unit excepted from the baseline says of it: the case, with what
/// is lifted and why, and the whole of `/proc` said where the build's audit
/// reads it -- the one way a unit of an image sees it.
fn excepted(out: &mut String, exception: Exception) {
    let _ = writeln!(
        out,
        "\n# Excepted from the baseline (§12, §5a): this unit {}.",
        exception.because()
    );
    if exception.lifts("ProcSubset") {
        let _ = writeln!(
            out,
            "{}=a granted exception of CONTRIBUTING §15",
            atomos_config::accounts::WHOLE_PROC
        );
    }
}

/// The calls `service` is allowed beyond the baseline's filter -- its
/// exception's, the clock's, its root case's, mounting's -- and the groups it is refused
/// within it, each a `SystemCallFilter=` line after the baseline's.
fn calls_beyond_the_baseline(out: &mut String, service: &Service) {
    if let Some(calls) = service
        .exception
        .map(Exception::calls)
        .filter(|calls| !calls.is_empty())
    {
        let _ = writeln!(out, "SystemCallFilter={}", calls.join(" "));
    }
    if service.clock == ClockAccess::Read || service.capabilities.contains(&Capability::SetClock) {
        // The clock's calls, which @system-service leaves out.
        let _ = writeln!(out, "SystemCallFilter=@clock");
    }
    if let User::Root(case) = service.user
        && !case.calls().is_empty()
    {
        let _ = writeln!(out, "SystemCallFilter={}", case.calls().join(" "));
    }
    if service.mounting == Mounting::OwnNamespace {
        let _ = writeln!(
            out,
            "SystemCallFilter={}\nPrivateMounts=yes",
            SystemCalls::Mount.group()
        );
    }
    // Refused groups, sorted and deduplicated as capabilities are.
    let mut groups: Vec<SystemCalls> = service.refused_calls.clone();
    groups.sort_unstable();
    groups.dedup();
    for group in groups {
        let _ = writeln!(out, "SystemCallFilter=~{}", group.group());
    }
}

/// What [`install`] writes for `service`: its unit, a link for each target
/// that wants it, and the preset's line that enables it -- what a step that
/// runs no program says it writes (Q-106).
pub(crate) fn written_by(service: &Service) -> Vec<Place> {
    let file = file_of(service);
    let enabled =
        !service.wanted_by.is_empty() || service.listening.is_some() || service.accepting.is_some();
    std::iter::once(Place::path(format!("{DIRECTORY}/{file}")))
        .chain(
            service
                .wanted_by
                .iter()
                .map(|target| Place::path(format!("{DIRECTORY}/{target}.wants/{file}"))),
        )
        .chain(
            service
                .socket_unit()
                .map(|_| {
                    let socket = format!("{}.socket", service.name);
                    [
                        Place::path(format!("{DIRECTORY}/{socket}")),
                        Place::path(format!(
                            "{DIRECTORY}/{}.wants/{socket}",
                            socket_target(service)
                        )),
                    ]
                })
                .into_iter()
                .flatten(),
        )
        .chain(enabled.then(|| Place::path(presets::PRESET)))
        .collect()
}

/// The file `service` is written in: a template's, `<name>@.service`, for
/// one an instance of which serves each connection its socket accepts.
fn file_of(service: &Service) -> String {
    if service.accepting.is_some() {
        format!("{}@.service", service.name)
    } else {
        format!("{}.service", service.name)
    }
}

/// Where a package's own units live.
pub(crate) const PACKAGED: &str = "/usr/lib/systemd/system";

/// systemd's own units that systemd's script enables, and every image keeps
/// running (Q-398): the login on the first console, the target the
/// network's file systems are mounted under, and the service that keeps
/// what a crash left in the firmware's store. No module installs systemd --
/// it arrives with what needs it -- and every image has it, so the root's
/// step writes these into the preset as this module's, before systemd's
/// script runs ([`presets`]).
pub const OWN: &[&str] = &[
    "getty@tty1.service",
    "remote-fs.target",
    "systemd-pstore.service",
];

/// [`presets::PRESET`] as the image keys it, for [`Module::replaceable`].
const PRESET_IN_THE_IMAGE: &str = presets::PRESET.split_at(1).1;

/// A refusal from the tree, as this module says it: with what it was doing,
/// which names the unit.
fn doing(what: String) -> impl FnOnce(atomos_modulekit::rootfs::Error) -> Error {
    move |source| Error::tree(ID, what, source)
}

/// What writing into a directory systemd reads units from takes
/// ([`systemfile::install_unit`]), and what only this module can make: its
/// one field is private here. A unit in an image is a record of this module's
/// rendered, or it is not written at all.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Builder(());

/// Write `file` -- a unit, or a drop-in, rendered here -- with the header that
/// says why: the one way any unit text reaches the image, and noted as the
/// builder's ([`placed_by_the_builder`]).
fn write_unit(rootfs: &mut Rootfs, file: &SystemFile) -> Result<(), Error> {
    systemfile::install_unit(rootfs, file, Builder(()))?;
    record::note(rootfs, &file.path);
    Ok(())
}

/// Make the link `link` to `target` in a directory systemd reads units
/// from -- one that enables a unit, or names a check's -- and note it as
/// the builder's ([`placed_by_the_builder`]): the one way this module links
/// a unit.
fn link_unit(
    rootfs: &mut Rootfs,
    link: &str,
    target: &str,
) -> Result<(), atomos_modulekit::rootfs::Error> {
    rootfs.link(link, target)?;
    record::note(rootfs, link);
    Ok(())
}

/// A generator of atomos's own, the program the image carries at
/// `program`, an absolute path: linked into
/// `/etc/systemd/system-generators` under its file's name, so that systemd runs it at every start and every reload, before it
/// loads a unit, and reads what it writes into the directories it is handed
/// with the units' own -- the one way a module places one, noted as the
/// builder's.
///
/// # Errors
///
/// [`Error::Unsupported`] for a `program` that is no absolute path of a
/// file; [`Error::Tree`], naming the generator.
pub fn generator(rootfs: &mut Rootfs, program: &str) -> Result<(), Error> {
    let link = generator_link(program).ok_or_else(|| Error::Unsupported {
        module: ID,
        problem: format!("a generator at {program:?}, which is no absolute path of a program"),
    })?;
    link_unit(rootfs, &link, program).map_err(doing(format!("placing the generator {link}")))
}

/// The link [`generator`] places for the program at `program`, in
/// `/etc/systemd/system-generators` under its file's name: nothing for a path that is not
/// absolute or names no file.
#[must_use]
pub fn generator_link(program: &str) -> Option<String> {
    program
        .strip_prefix('/')
        .and_then(|path| path.rsplit('/').next())
        .filter(|name| !name.is_empty())
        .map(|name| format!("{GENERATORS}/{name}"))
}

/// Enable a unit of the machine's own for `module`: the link that starts
/// it, and its line in the image's preset (Q-398), so that what starts is
/// declared where systemd reads it and `systemctl preset` changes nothing.
/// The unit is the one `link` names -- an instance's name for an instance;
/// `what` says what was being done where the image refuses the link.
fn enable_own(
    rootfs: &mut Rootfs,
    module: ModuleId,
    (link, target): (&str, &str),
    what: String,
) -> Result<(), Error> {
    link_unit(rootfs, link, target).map_err(doing(what))?;
    let unit = link.rsplit('/').next().unwrap_or(link);
    presets::decide(rootfs, module, unit)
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
/// for a makeshift the closed list does not admit in its unit -- an
/// interpreter, a command not named by its path, a command run past the
/// unit (`atomos_config::makeshift`); and [`Error::Tree`], naming the unit.
pub fn install(rootfs: &mut Rootfs, module: ModuleId, service: &Service) -> Result<(), Error> {
    // What a makeshift is refused for comes last: a service refused for
    // something of its own is told that first.
    if let Some(problem) = unsayable(service)
        .or_else(|| serving::unsayable_serving(service))
        .or_else(|| left_behind(rootfs, service))
        .or_else(|| unlisted_makeshift(service))
    {
        return Err(Error::Unsupported {
            module: ID,
            problem: format!("the {} service: {problem}", service.name),
        });
    }
    let file = file_of(service);

    write_unit(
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
        enable_own(
            rootfs,
            module,
            (&link, &format!("../{file}")),
            format!("enabling {file} for {target}"),
        )?;
    }
    if let Some(contents) = service.socket_unit() {
        let socket = format!("{}.socket", service.name);
        write_unit(
            rootfs,
            &SystemFile {
                path: format!("{DIRECTORY}/{socket}"),
                contents,
                because: format!("the socket of the {} service", service.name),
            },
        )?;
        let target = socket_target(service);
        enable_own(
            rootfs,
            module,
            (
                &format!("{DIRECTORY}/{target}.wants/{socket}"),
                &format!("../{socket}"),
            ),
            format!("enabling {socket} for {target}"),
        )?;
    }
    Ok(())
}

/// Whether `service` runs among the machine's processes and reads them by
/// number: one of root's cases that does ([`Root::shares_processes`]), or a
/// service account's that reads its callers ([`Pids::Callers`]).
fn sees_the_machine_s_processes(service: &Service) -> bool {
    match service.user {
        User::Root(case) => case.shares_processes().is_some(),
        User::Fixed(_) => matches!(service.pids, Pids::Callers(_)),
        User::Dynamic => false,
    }
}

/// The target a service's socket is enabled for: `sockets.target`, or
/// `sysinit.target` for a service [`Service::early`], whose socket listens
/// before anything with systemd's default dependencies starts.
pub(super) fn socket_target(service: &Service) -> &'static str {
    if service.early {
        "sysinit.target"
    } else {
        "sockets.target"
    }
}

/// The module, for the registry.
///
/// Contributes no steps of its own for the same reason `system-file` does not:
/// the configuration reaches it through the modules that describe services,
/// not directly.
#[derive(Debug)]
pub struct SystemdUnit;

impl Module for SystemdUnit {
    fn id(&self) -> ModuleId {
        ID
    }

    fn after(&self) -> &'static [ModuleId] {
        &[systemfile::ID]
    }

    /// systemd's own, which every image keeps as systemd's script enables
    /// them: [`OWN`].
    fn package_units(&self) -> &'static [&'static str] {
        OWN
    }

    /// The preset is a registry, not a configuration file: every module
    /// that runs a package's unit adds its line, as every module that makes
    /// an account adds to the account files ([`presets`]). It is shared by
    /// construction, and says the same whatever order the lines came in.
    fn replaceable(&self) -> &'static [&'static str] {
        &[PRESET_IN_THE_IMAGE]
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

    /// Requirement: a generator of atomos's is placed one way, a link of its
    /// file's name in the generators' directory to the program. Technique:
    /// equivalence partitioning -- an absolute path, one that is not, one
    /// naming no file, and a place already taken. Oracle:
    /// systemd.generator(7), which runs what `/etc/systemd/system-generators`
    /// holds.
    #[test]
    fn a_generator_is_linked_by_its_name_and_only_a_program_s_absolute_path_is_one() {
        let mut rootfs = atomos_modulekit::rootfs::Rootfs::new();
        super::generator(&mut rootfs, "/usr/lib/atomos/a-generator").expect("placed");
        assert_eq!(
            rootfs
                .entries()
                .get("etc/systemd/system-generators/a-generator")
                .map(|entry| entry.content.clone()),
            Some(atomos_modulekit::rootfs::Content::Symlink(
                "/usr/lib/atomos/a-generator".to_owned()
            ))
        );
        assert_eq!(
            super::generator_link("/usr/lib/atomos/a-generator").as_deref(),
            Some("/etc/systemd/system-generators/a-generator")
        );
        for refused in ["a-generator", "/usr/lib/atomos/"] {
            assert_eq!(super::generator_link(refused), None);
            let said = super::generator(&mut rootfs, refused)
                .expect_err("no program")
                .to_string();
            assert!(
                said.contains(&format!(
                    "a generator at {refused:?}, which is no absolute path of a program"
                )),
                "{said}"
            );
        }
        rootfs
            .write("/etc/systemd/system-generators/taken", b"", 0o644)
            .expect("written");
        let said = super::generator(&mut rootfs, "/usr/lib/atomos/taken")
            .expect_err("taken")
            .to_string();
        assert!(
            said.contains("placing the generator /etc/systemd/system-generators/taken"),
            "{said}"
        );
    }

    #[test]
    fn the_container_host_lifts_every_directive_of_the_baseline() {
        // `NoNewPrivileges` among them, which every container would
        // inherit (Q-550, granted).
        for (directive, _) in BASELINE {
            assert!(
                super::Exception::ContainerHost.lifts(directive),
                "{directive}"
            );
        }
    }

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
                "unbound.service",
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
            super::boot_critical(rootfs, super::ID, unit, super::Failed::Said)
                .expect("made a check");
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
        assert_eq!(given(&mut rootfs, "unbound.service"), restarted);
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
        // Linked relatively, as `install` links what it enables.
        assert_eq!(
            required,
            Some(atomos_modulekit::rootfs::Content::Symlink(
                "../atomos-own.service".to_owned()
            ))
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
                super::Place::path(super::presets::PRESET),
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
}
