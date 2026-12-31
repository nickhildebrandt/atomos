// SPDX-License-Identifier: Apache-2.0

//! One manifest per program (decision 0323; "one description per
//! program", the owner's words): who it runs as, how it starts and ends,
//! what it may write and read, which devices, network, capabilities and
//! system calls it is granted, how much of the machine it may use and the
//! credentials it is handed -- written once, at build, and compiled into
//! what holds the program to it: its unit's walls ([`Walls`]) and, for a
//! system service, its `AppArmor` profile ([`Profile`]).
//!
//! Nothing of it runs on the machine. systemd stays the manager that
//! applies it (Nick, 2026-12-23 07:20): the build writes the unit from the
//! manifest and systemd reads the unit. There is no launcher of atomos's
//! own and no second list of processes.
//!
//! A leaf but for atomos's one table of its own programs
//! (`atomos_programs`), itself a leaf, by whose entry a manifest names one
//! of them ([`ProgramManifest::own`]): the unit writer (`atomos-modules`),
//! the claims (`atomos-config`) and the test oracles (`atomos-testkit`) all
//! reach it, so that a fact a unit and its claims share is said once, here
//! ([`facts`], [`Device::directives`], [`AddressFamily`]).
//!
//! | Part | Where |
//! | --- | --- |
//! | Identity | [`ProgramManifest::own`], [`User`], [`Root`], [`Pids`] |
//! | Start and end | [`Kind`], [`Restart`], [`Stopped`], [`Patience`], [`Failing`], [`Succeeding`], [`Command`], [`Output`] |
//! | Paths | [`Directories`], [`GroupAccess`], [`Shown`], [`DevSeen`], and the manifest's own lists |
//! | Devices, network, capabilities, clock, system calls, code | [`Device`], [`Session`], [`Network`], [`atomos_ip_address::Prefix`], [`Group`], [`AddressFamily`], [`Capability`], [`ClockAccess`], [`SystemCalls`], [`Mounting`], [`Helpers`], [`Exception`], [`Executes`] |
//! | Resources | [`Limits`] |
//! | What it changes by itself | [`ProgramManifest::acts`], [`ProgramManifest::changes`] |
//! | The baseline | [`BASELINE`], [`WRITE_XOR_EXECUTE`], [`OPENS_BENEATH`], [`Realtime`], [`REALTIME_LIMITED_BECAUSE`] |
//! | The compiler | [`Walls`], [`written_places_unexecuted`], and the `AppArmor` half of it, [`Profile`] by [`Class`], held by it as [`Enforcement`] says |
//! | What it may do, said for a person | [`rights::Rights`], each grant with its reason, by the vocabulary's or by [`ProgramManifest::reasons`] |
//! | The systemd that reads it | [`facts::SYSTEMD`], [`facts::systemd_knows`] |

#![forbid(unsafe_code)]

mod addresses;
mod apparmor;
mod baseline;
mod compile;
pub mod facts;
mod identity;
mod lifecycle;
mod paths;
mod resources;
pub mod rights;
mod session;
mod variables;
mod walls;

use std::collections::BTreeMap;
use std::num::NonZeroU8;

use atomos_programs::Program;

pub use addresses::Group;
pub use apparmor::{
    ABI, Access, Class, Disconnected, Enforcement, Grant, Handed, OBSERVED_BECAUSE, Observed,
    Profile, Rule, SocketType, TRACED_STEPS, Unsayable,
};
pub use baseline::{
    BASELINE, OPENS_BENEATH, REALTIME_LIMITED_BECAUSE, Realtime, WRITE_XOR_EXECUTE,
};
pub use compile::{Walls, written_places_unexecuted};
pub use identity::{Pids, Root, Slice, User};
pub use lifecycle::{
    BETWEEN_TRIES, Backoff, Command, Failing, Input, Kind, Output, Patience, Recovery, Restart,
    STOP_DEFAULT, Stopped, Succeeding, Tries,
};
pub use paths::{
    Alone, BUS_DIRECTORY, DevSeen, Directories, GroupAccess, JOURNAL_CONTROL, NOTIFY_SOCKET,
    PASSWORD_QUESTIONS, PCR_EXTENSION, PCR_POLICY, Preserved, SESSION_RECORDS, Shown,
};
pub use resources::Limits;
pub use session::{
    COMPOSITOR_OWN, COMPOSITOR_TOLD, COMPOSITOR_UNSET, DECODER_RANKS, HANDED_BACK,
    MESA_ENVIRONMENT, NO_ACCESSIBILITY, NO_PLATFORM_ACCESSIBILITY, PERSON_UMASK,
    PLATFORM_ACCESSIBILITY, PersonBus, PersonsOwn, RUNTIME_DIRECTORY, SCHEMA_DIRECTORY,
    SESSION_BUS, SESSION_CLASS, SESSION_DESKTOP, SESSION_TYPE, SESSION_UNSET, SHADER_CACHE,
    SHADER_CACHE_BOUND, SOFTWARE_RASTERISER, Screen, Session, SessionEnvironment,
    TOOLKIT_ACCESSIBILITY, UNKILLED, WAYLAND_DISPLAY, console_held,
};
pub use variables::{BYPASSING, Unsettable, Variable};
pub use walls::{
    A_BROWSER, A_BROWSER_BEARS, A_NODE_SERVICE_BEARS, AN_ACCOUNT_LOOK_UP_BEARS,
    AN_EGL_PROGRAM_BEARS, AN_SSH_SERVER_BEARS, AddressFamily, BORNE, BROWSER_PROGRAM, Borne,
    Capability, ClockAccess, Departure, Device, Exception, Executes, Mounting, NODE_PROGRAM,
    Network, RUNS, Runs, SystemCalls, borne, run_by,
};

/// Whether a program starts helpers that confine themselves (decision
/// 0139): each lays a Landlock domain and a seccomp filter of its own
/// before its work, which takes the system calls that make them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Helpers {
    /// It starts none.
    #[default]
    None,
    /// It starts helpers that confine themselves: its unit allows the calls
    /// that lay a Landlock domain and a seccomp filter, systemd's
    /// [`Helpers::SANDBOX`] -- which the baseline's `@system-service` leaves
    /// out, so that a helper of a service that is not granted them is
    /// refused them and ends before its work (initstudy F-I1).
    Confined,
}

impl Helpers {
    /// systemd's group of the calls that lay a Landlock domain and a
    /// seccomp filter: `landlock_create_ruleset`, `landlock_add_rule`,
    /// `landlock_restrict_self` and `seccomp`.
    pub const SANDBOX: &str = "@sandbox";
}

/// One program, as the build knows it: what runs, as whom, with what it may
/// reach, and how it starts and ends -- everything its walls are compiled
/// from. What a unit alone says (where it stands among the other units, and
/// what activates it) is the unit writer's, beside it.
///
/// Every field a manifest does not set stays at the closed end
/// ([`ProgramManifest::new`]): nothing reached, written, granted or started
/// -- but where its code may come from ([`Executes`]), which a project's
/// own service says and atomos's own units do not say yet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProgramManifest {
    /// Its name: its unit's, without `.service`.
    pub name: String,
    /// One line, shown by `systemctl status`.
    ///
    /// Written as it is, with `%` escaped. A line break or a backslash at
    /// the end would make it more than one line, and nothing here can write
    /// that: the check step refuses such a kiosk program (`kiosk.command`),
    /// which the kiosk's names, and every other caller writes its own
    /// literal.
    pub description: String,
    /// Which of atomos's own programs it runs, by its entry in the one
    /// table of them (`atomos_programs`), which alone says where it lies
    /// ([`Program::path`]): never a path of the manifest's own. `None` for a
    /// program that is not atomos's -- a package's, or a command of the
    /// system's -- which [`Self::start`] names by its path.
    pub own: Option<&'static Program>,
    /// What it is started with, as the program is to receive it: its
    /// arguments alone, for one of atomos's own ([`Self::own`]), whose path
    /// the table says; the program first and its arguments after it, for
    /// any other. [`Self::argv`] is the whole of it.
    ///
    /// Each word is escaped on the way into the unit, so whatever a word says
    /// reaches the program as that word. The program is an absolute path,
    /// because a first word that began with `-`, `@`, `+`, `:` or `!` would
    /// be read as a prefix rather than as the program.
    pub start: Vec<String>,
    /// The steps of a oneshot that runs several, in order, each run to its
    /// end before the next (`ExecStart=`, a line each): for a start one of
    /// whose steps runs outside the sandbox, or may fail without failing
    /// the start ([`Command`]). With them [`Self::start`] is empty: one way
    /// to say a start.
    pub commands: Vec<Command>,
    /// What to run before it, in order. Each runs to completion first.
    pub start_before: Vec<Vec<String>>,
    /// What to run once it is up, in order (`ExecStartPost=`): each runs to
    /// completion, and it counts as started -- what is ordered after it
    /// waits -- only once the last has. One that fails fails the start.
    pub start_after: Vec<Vec<String>>,
    /// What to run once it has stopped, in order -- however it stopped:
    /// finished, failed, stopped or killed at its time limit. What a run
    /// leaves that must not outlive it is taken away here, where nothing
    /// the run did can keep it from happening.
    pub stop_after: Vec<Vec<String>>,
    /// What a reload runs (`ExecReload=`), word by word, as the program
    /// does; empty where it has none.
    pub reload: Vec<String>,
    /// How its manager decides it is up.
    pub kind: Kind,
    /// What its manager does when it stops.
    pub restart: Restart,
    /// How long it may go without telling its manager it is alive
    /// (`WatchdogSec=`), as systemd reads a span: past it, it is taken for
    /// hung, killed and started again as [`Self::restart`] says. For a
    /// [`Kind::Notify`] or [`Kind::NotifyReload`] one alone, which says it
    /// is alive over the same socket it says it is ready on.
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
    /// The exit status a run ends with that is no failure of the unit, as
    /// the program declares and says it: a hand-over it refused; a wait
    /// that ran out on what is the world's doing and not the machine's --
    /// `atomos-time wait`'s 3, a clock no server set within it, which a
    /// boot's assessment, failing on any unit failed, would otherwise count
    /// against the version that runs; or the vault shut by the machine's
    /// measured state (Q-499) (`SuccessExitStatus=`).
    pub declared_status: Option<u8>,
    /// How long its start may take, for one whose start is not its run --
    /// a oneshot's is its [`Limits::time`] (`TimeoutStartSec=`).
    pub start_patience: Option<Patience>,
    /// What its failing does to the machine.
    pub failing: Failing,
    /// What its succeeding does to the machine.
    pub succeeding: Succeeding,
    /// Where what it reads comes from: nothing, or the machine's console,
    /// where a person answers what it asks ([`Input::Console`]).
    pub standard_input: Input,
    /// Where what it says on its standard error goes: the journal, or the
    /// machine's console as well -- for a word that has to leave the
    /// machine as it is said, where somebody at the console, or the host of
    /// a virtual machine that keeps its console's log, reads it: the
    /// keyring's alarm where the vault did not open (Q-499). One that halts
    /// the machine says its reason there in any case.
    pub standard_error: Output,
    /// Where what it says on its standard output goes: the journal, or the
    /// machine's console as well -- for what a person at the machine reads
    /// as the result, the summary of atomos Setup's installation among it.
    pub standard_output: Output,
    /// Who it runs as.
    pub user: User,
    /// Whose PID namespace a service account's processes run in
    /// ([`Pids`]). Root's is its case's ([`Root::shares_processes`]).
    pub pids: Pids,
    /// The slice of the system's manager its control group is in
    /// ([`Slice`]): its layer's, the slice of the account it runs as, or
    /// that account's session slice.
    pub slice: Slice,
    /// How much the kernel weighs it, in thousandths of the bound met, when
    /// it picks what to kill for memory (`OOMScoreAdjust=`, `oom_score_adj`
    /// of proc(5)): `None` leaves it the system manager's own, 0; a person's
    /// session's programs say theirs, below what the person's service
    /// manager gives the person's apps.
    pub oom_score_adjust: Option<i16>,
    /// Why a user of the moment that reaches ZFS, or may write a path beside
    /// its own directories, makes nothing that outlasts it -- one line, said
    /// in its unit as `X-AtomosLeavesNothing=`, which systemd reads past and
    /// the build's audit of the finished image reads (§12b). Nothing for any
    /// other program, which has nothing to declare.
    pub leaves_nothing: Option<String>,
    /// Groups it is in besides its own (`SupplementaryGroups=`): what it may
    /// read or reach of another service's, by that service's group -- a
    /// positive act, as a capability is.
    pub groups: Vec<String>,
    /// A login session on a console of the machine's, for a program that
    /// puts something on its screen.
    pub session: Option<Session>,
    /// The person's own bus, for a program of the person's session that
    /// serves on it or calls over it: `None` for one that speaks to none.
    pub person_bus: Option<PersonBus>,
    /// The virtual console it holds as the controlling terminal of a session
    /// of its own, by number, given it by systemd on its standard input: for
    /// the holder of a compositor's session's console alone
    /// ([`Root::ConsoleHolder`]), which the unit writer writes beside the
    /// session's unit itself (decision 0293, rule 2). Never beside
    /// [`ProgramManifest::session`].
    pub console: Option<u8>,
    /// The directory it starts in, if it cares.
    pub working_directory: Option<String>,
    /// Variables it is started with: each a [`Variable`], which refuses a
    /// name systemd does not set and one that would hand OpenSSL another
    /// policy than the machine's.
    pub environment: BTreeMap<Variable, String>,
    /// A file of variables its manager reads as it starts it
    /// (`EnvironmentFile=`), after [`Self::environment`]: one another unit
    /// writes for it, which must be there -- without it the program does
    /// not start, and its unit says why.
    pub environment_file: Option<String>,
    /// The environment variable its processes find the boot's identifier
    /// in, as systemd says it (`%b`): where the kernel says it, `/proc/sys`,
    /// is hidden from a unit by `ProcSubset=pid`.
    pub boot_in: Option<Variable>,
    /// What its manager reads into its own credential directory as it
    /// starts it: the credential's name, and where it is read from -- a
    /// file, or a socket that answers with it, as the keyring does
    /// (decision 0033). Never by a name alone, which systemd would look up
    /// first in what the machine was handed at its start (decision 0337):
    /// the build's audit refuses that. In memory, its alone, and gone when
    /// it stops.
    pub credentials: Vec<(String, String)>,
    /// The names among [`Self::credentials`] it starts without: each given
    /// `atomos_secret::credential::NOT_GIVEN` where its source does not
    /// answer (`SetCredential=`, which systemd takes as the default of a
    /// credential it cannot load; never empty, which systemd 257 refuses in a
    /// unit file) -- for a program whose own start decides what it does
    /// without them, rather than one systemd does not start.
    pub optional_credentials: Vec<String>,
    /// Credentials its manager imports for it from what the machine was
    /// handed at boot -- a hypervisor's SMBIOS among it -- by name
    /// (`ImportCredential=`): in memory, its alone. `atomos.vault`, the
    /// keyring's, alone (decision 0337), which the build's audit holds.
    pub imported_credentials: Vec<String>,
    /// Files its manager opens for it, read-only, before its walls stand,
    /// and hands in by name (`OpenFile=<path>:<name>:read-only`,
    /// `LISTEN_FDNAMES`): the name, and the file's path. The program reads
    /// the file it was handed, from its start each time, as the one opened
    /// now -- a file of `/proc` its walls hide among them, whose kernel
    /// writes it anew at each read.
    pub open_files: Vec<(String, String)>,
    /// What it reads of `/proc` beside its own processes, each file by its
    /// path -- `/proc/cmdline`, a setting under `/proc/sys` -- however it
    /// is handed it: what `ProcSubset=pid`, which the baseline keeps,
    /// hides from it. Each is reached through its walls, or its unit is
    /// refused ([`Walls::proc_unreached`]): its manager reads it for it as
    /// it starts it, a credential among [`Self::credentials`] read from that
    /// path -- for what holds for the whole boot, as the credential is a
    /// copy of the moment --, or opens it for it, a file among
    /// [`Self::open_files`] at that path, read again as it changes; or its
    /// case's exception lifts `ProcSubset=` (§15). What `uname(2)`,
    /// `sysinfo(2)`, CPUID or sysfs answer, or systemd says
    /// ([`Self::boot_in`]), is read without `/proc`, and is none of it.
    pub proc_reads: Vec<String>,
    /// The directories its manager makes and hands to it.
    pub directories: Directories,
    /// Paths it may write beside its own directories.
    ///
    /// The escape from `ProtectSystem=strict`, and deliberately a list of
    /// exceptions rather than a switch: each one is visible in the unit and
    /// in review. A path another service makes, which may not be there yet
    /// as this one starts, is written with systemd's `-` before it: left
    /// out where it is not there, where systemd would refuse to start.
    pub writable: Vec<String>,
    /// Paths it reads that it cannot start without: a path missing is a unit
    /// that does not start and says why, rather than a program that answers
    /// with nothing. Read-only, as everything outside its own directories is
    /// under `ProtectSystem=strict`.
    pub readable: Vec<String>,
    /// Paths it may not reach at all, though the baseline would let it read
    /// them (`InaccessiblePaths=`, each where it is): another service's
    /// configuration and runtime, which it has no business with.
    pub hidden: Vec<String>,
    /// Of `/run`, an empty one of its own (`TemporaryFileSystem=/run`), and
    /// in it these alone ([`Shown`]): no socket of systemd's or of another
    /// daemon's is there for it to reach, and none a later systemd adds.
    /// `None` leaves it the machine's -- but to a case of root's that may
    /// open a local socket, which is given one of its own whatever this
    /// says (`Root::local_sockets`), or whose program says its act done
    /// ([`Kind::Act`]), and to which the unit module adds what its case and
    /// its kind need: the manager's notify socket for a program that tells
    /// its manager it is ready ([`Kind::tells_its_manager`]), the system
    /// bus where the case reaches the manager over it
    /// (`Root::acts_on_the_manager`).
    pub own_run: Option<Vec<Shown>>,
    /// What of a person's own a program of the person's session sees
    /// ([`PersonsOwn`]): `None` for every other program.
    pub persons_own: Option<PersonsOwn>,
    /// How it sees `/dev` ([`DevSeen`]).
    pub dev: DevSeen,
    /// Devices it may reach, which is a positive act (§12).
    pub devices: Vec<Device>,
    /// A `/dev` of its own, with the pseudo devices in it and nothing else:
    /// for a program granted no device, which then cannot even see what the
    /// machine has plugged in. Never beside a grant or a session, whose
    /// devices it would hide.
    pub private_devices: bool,
    /// An IPC namespace of its own (`PrivateIPC=yes`): no System V IPC
    /// object or POSIX message queue shared with any other process, another
    /// program of its user's among them. No user namespace comes with it:
    /// under the baseline's `ProtectProc=invisible` a process of another
    /// user namespace than the reader's is hidden whatever its user, as the
    /// kernel's check for reading another process asks for the same user
    /// namespace (security/commoncap.c, `cap_ptrace_access_check`), so a
    /// server in one of its own could tell none of its clients by their
    /// `/proc` (docs/modules/media.md). A root case says its user namespace
    /// itself where it opens a local socket (decision 0327).
    pub private_ipc: bool,
    /// How its unit refuses it realtime scheduling for itself
    /// ([`Realtime`]): by the baseline's filter, or, where its threads are
    /// granted realtime from outside alone, by its realtime limit at 0 in
    /// the filter's place (decision 0253, amended 2026-12-30).
    pub realtime: Realtime,
    /// What it may reach over the network.
    pub network: Network,
    /// The address families it opens beside its network's, each a
    /// positive grant: netlink, for one that asks the kernel over it
    /// (rtnetlink(7)) -- an interface's addresses, and the announcement of
    /// each one added or taken away --, or a packet socket for one that
    /// reads an interface's frames. Families of their own rather than a
    /// [`Network`], because what each reaches is the kernel or an
    /// interface, whatever the program reaches beside it.
    pub families: Vec<AddressFamily>,
    /// Where the code it runs may come from ([`Executes`]).
    pub executes: Executes,
    /// Capabilities it was granted, which is a positive act and never a
    /// default.
    pub capabilities: Vec<Capability>,
    /// What it may do with the kernel's discipline of the clock, short of
    /// setting it, which is [`Capability::SetClock`]'s.
    pub clock: ClockAccess,
    /// Groups of system calls it is refused by name, beside the baseline's
    /// list of what it may make: said in the unit, so that a reader -- and a
    /// claim -- sees that a program which reaches the network and reads what
    /// a remote sends can never mount anything (Q-454).
    pub refused_calls: Vec<SystemCalls>,
    /// Whether it starts helpers that confine themselves ([`Helpers`]): the
    /// calls they lay their walls with allowed beside the baseline's.
    pub helpers: Helpers,
    /// Whether it mounts a filesystem ([`Mounting`]).
    pub mounting: Mounting,
    /// The one case, if any, in which it cannot run under the baseline. A
    /// closed list, decided where it is written rather than by the caller.
    pub exception: Option<Exception>,
    /// Whether its `AppArmor` profile holds it ([`Enforcement`]): a system
    /// service's alone ([`Class::System`]).
    pub apparmor: Enforcement,
    /// Why it reaches what no mount of its own namespace holds, which its
    /// profile then attaches and reads beneath a place of its own
    /// ([`Disconnected`]): `None` for every program that does not.
    pub disconnected: Option<Disconnected>,
    /// How much of the machine it may use.
    pub limits: Limits,
    /// Why it is granted each grant no vocabulary has a word for (decision
    /// 0411, rule 3), by the grant: a path it may write
    /// ([`Self::writable`], without systemd's `-`), a path of `/run` it is
    /// shown ([`Self::own_run`]), a group it is in ([`Self::groups`]) --
    /// one line each, said in its listing of what it may do
    /// ([`rights::Rights`]), which refuses such a grant without one. A
    /// grant of a closed vocabulary -- a capability, a device, a network,
    /// a case of root's, an exception -- is reasoned by its vocabulary.
    pub reasons: BTreeMap<String, String>,
}

impl ProgramManifest {
    /// A program that starts nothing, reaches nothing, writes nothing and is
    /// granted nothing: every field at the closed end, which is §12's
    /// default rather than a convenience.
    #[must_use]
    pub fn new(name: impl Into<String>, description: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            description: description.into(),
            own: None,
            start: Vec::new(),
            commands: Vec::new(),
            start_before: Vec::new(),
            start_after: Vec::new(),
            stop_after: Vec::new(),
            reload: Vec::new(),
            kind: Kind::Simple,
            restart: Restart::OnFailure,
            watchdog: None,
            kept_descriptors: None,
            stopped: Stopped::AsAnything,
            declared_status: None,
            start_patience: None,
            failing: Failing::Said,
            succeeding: Succeeding::Said,
            standard_input: Input::Nothing,
            standard_error: Output::Journal,
            standard_output: Output::Journal,
            user: User::Dynamic,
            pids: Pids::Machine,
            slice: Slice::Layer,
            oom_score_adjust: None,
            leaves_nothing: None,
            groups: Vec::new(),
            session: None,
            person_bus: None,
            console: None,
            working_directory: None,
            environment: BTreeMap::new(),
            environment_file: None,
            boot_in: None,
            credentials: Vec::new(),
            optional_credentials: Vec::new(),
            imported_credentials: Vec::new(),
            open_files: Vec::new(),
            proc_reads: Vec::new(),
            directories: Directories::default(),
            writable: Vec::new(),
            readable: Vec::new(),
            hidden: Vec::new(),
            own_run: None,
            persons_own: None,
            dev: DevSeen::AsItsDevicesAllow,
            devices: Vec::new(),
            private_devices: false,
            private_ipc: false,
            realtime: Realtime::Filtered,
            network: Network::None,
            families: Vec::new(),
            executes: Executes::AnyPathItMayRead,
            capabilities: Vec::new(),
            clock: ClockAccess::Closed,
            refused_calls: Vec::new(),
            helpers: Helpers::None,
            mounting: Mounting::Never,
            exception: None,
            apparmor: Enforcement::Unprofiled,
            disconnected: None,
            limits: Limits::default(),
            reasons: BTreeMap::new(),
        }
    }

    /// `grant` -- a path it may write or is shown of `/run`, or a group it
    /// is in -- reasoned: why it is granted it ([`Self::reason`]).
    #[must_use]
    pub fn because(mut self, grant: &str, why: &str) -> Self {
        self.reason(grant, why);
        self
    }

    /// Say why it is granted `grant` -- a path it may write or is shown of
    /// `/run`, or a group it is in ([`Self::reasons`]): a path written
    /// with systemd's `-` before it by the path alone.
    pub fn reason(&mut self, grant: &str, why: &str) {
        let bare = grant.strip_prefix('-').unwrap_or(grant);
        self.reasons.insert(bare.to_owned(), why.to_owned());
    }

    /// The program to run, by its path, and its arguments: one that is not
    /// atomos's own ([`Self::program`] is that).
    #[must_use]
    pub fn running(mut self, argv: &[&str]) -> Self {
        self.own = None;
        self.start = argv.iter().map(|part| (*part).to_owned()).collect();
        self
    }

    /// The program of atomos's own to run, by its entry in the table
    /// (`atomos_programs`), with `arguments`.
    #[must_use]
    pub fn program(mut self, program: &'static Program, arguments: &[&str]) -> Self {
        self.own = Some(program);
        self.start = arguments.iter().map(|part| (*part).to_owned()).collect();
        self
    }

    /// The whole of what it is started with: its program's path -- the
    /// table's, for one of atomos's own -- and its arguments; empty for one
    /// that starts as a oneshot's steps ([`Self::commands`]).
    #[must_use]
    pub fn argv(&self) -> Vec<String> {
        self.own
            .map(|program| program.path.to_owned())
            .into_iter()
            .chain(self.start.iter().cloned())
            .collect()
    }

    /// Whether it opens files beneath a directory with `openat2(2)`: what
    /// the entry in the table of atomos's programs says
    /// ([`Program::opens_beneath`], declared with its crate and held to the
    /// calls its crates make) of any program its unit runs -- its own, by
    /// its row or by its path, each step of a oneshot's, and what runs
    /// before, after and on a reload, all under the one filter -- so that
    /// no way of naming a program of atomos's own passes the property by;
    /// never for a program that is not atomos's own, whose calls nothing
    /// here knows. Its walls leave `RestrictSUIDSGID=` out for it
    /// ([`Walls::decided`]), where that costs no protection
    /// ([`Walls::beneath_unlifted`]).
    #[must_use]
    pub fn opens_beneath(&self) -> bool {
        self.programs_run().any(|path| {
            atomos_programs::PROGRAMS
                .iter()
                .any(|program| program.path == path && program.opens_beneath)
        })
    }

    /// The path of every program its unit runs: its start's, each step's
    /// of a oneshot, and what runs before it, after it, once it has
    /// stopped and on a reload -- each line's first word.
    fn programs_run(&self) -> impl Iterator<Item = &str> {
        let own = self.own.map(|program| program.path);
        let started = self.own.is_none().then(|| self.start.first()).flatten();
        own.into_iter().chain(started.map(String::as_str)).chain(
            self.commands
                .iter()
                .filter_map(|command| command.argv.first())
                .chain(
                    self.start_before
                        .iter()
                        .chain(&self.start_after)
                        .chain(&self.stop_after)
                        .chain(std::iter::once(&self.reload))
                        .filter_map(|line| line.first()),
                )
                .map(String::as_str),
        )
    }

    /// The acts of the owner's closed list it does by itself
    /// ([`atomos_programs::Act`]; CONTRIBUTING §11e, "What runs by
    /// itself"), as its crate declares them with its other facts: none by
    /// default, and none for a program that is not atomos's own, whose code
    /// no grant of atomos's holds.
    #[must_use]
    pub fn acts(&self) -> &'static [atomos_programs::Act] {
        self.own.map_or(&[], |program| program.acts)
    }

    /// The other kinds of change of persistent state its code holds beside
    /// creation ([`atomos_programs::Change`]), as its crate declares them:
    /// none for a program that is not atomos's own.
    #[must_use]
    pub fn changes(&self) -> &'static [atomos_programs::Change] {
        self.own.map_or(&[], |program| program.changes)
    }

    /// What it may reach.
    #[must_use]
    pub fn reaching(mut self, network: Network) -> Self {
        self.network = network;
        self
    }

    /// One of the cases this project has decided cannot run under the
    /// baseline.
    ///
    /// Not a way to lift a directive: the argument is the *case*, and what
    /// it lifts is decided here (§5a).
    #[must_use]
    pub fn excepted(mut self, exception: Exception) -> Self {
        self.exception = Some(exception);
        self
    }

    /// The case of root's it runs as where it may open a local socket
    /// (`AF_UNIX`): its case answers or asks over one
    /// ([`Root::local_sockets`]), or it says its act done over the
    /// manager's notify socket ([`Kind::Act`], roadmap M24.107). Such a
    /// program sees a `/run` of its own ([`Self::run_shown`]) and runs in a
    /// user namespace of its own (decision 0327, points 1 and 4); `None`
    /// for any other.
    #[must_use]
    pub fn root_with_a_local_socket(&self) -> Option<Root> {
        match self.user {
            User::Root(case) if case.local_sockets() || self.kind == Kind::Act => Some(case),
            User::Root(_) | User::Dynamic | User::Fixed(_) => None,
        }
    }

    /// What of the machine's `/run` it is shown where it sees one of its
    /// own ([`Self::own_run`]), in the order its unit binds it; `None` where
    /// it sees the machine's.
    ///
    /// A case of root's that may open a local socket sees one of its own
    /// whatever its manifest says ([`Self::root_with_a_local_socket`]): the
    /// one way it cannot reach the manager's private socket and its Varlink
    /// services, and none a later systemd adds. The manager's notify socket
    /// where systemd waits for it to say it is ready
    /// ([`Kind::tells_its_manager`]); the bus's directory where its case
    /// acts on the manager over the bus ([`Root::acts_on_the_manager`]),
    /// which must be there as it starts -- a service that starts before the
    /// bus's socket is made has it made for it by its module, and waits for
    /// that (decision 0327 as amended 2026-12-28); systemd's measuring
    /// service where its case asks for a measurement
    /// ([`Root::asks_for_a_measurement`]), after whose socket its module
    /// orders it; journald's Varlink service where its case asks journald
    /// ([`Root::asks_journald`]), after journald, which makes that socket
    /// itself; and what its manifest shows.
    #[must_use]
    pub fn run_shown(&self) -> Option<Vec<Shown>> {
        let case = self.root_with_a_local_socket();
        if self.own_run.is_none() && case.is_none() {
            return None;
        }
        let notify = self.kind.tells_its_manager().then(|| Shown {
            needed: true,
            ..Shown::read(NOTIFY_SOCKET)
        });
        // Never left out: a bind is made once, as the service starts, and a
        // directory missing then would be missing for the service's life,
        // its bus never there for it (decision 0327 as amended 2026-12-28).
        let bus = case.and_then(Root::acts_on_the_manager).map(|_| Shown {
            needed: true,
            ..Shown::read(BUS_DIRECTORY)
        });
        let measuring = case
            .filter(|case| case.asks_for_a_measurement())
            .map(|_| Shown {
                needed: true,
                ..Shown::read(PCR_EXTENSION)
            });
        let journald = case.filter(|case| case.asks_journald()).map(|_| Shown {
            needed: true,
            ..Shown::read(JOURNAL_CONTROL)
        });
        Some(
            notify
                .into_iter()
                .chain(bus)
                .chain(measuring)
                .chain(journald)
                .chain(self.own_run.iter().flatten().cloned())
                .collect(),
        )
    }

    /// What its unit's walls are compiled from: the one way to them.
    #[must_use]
    pub fn walls(&self) -> Walls<'_> {
        Walls::of(self)
    }
}
