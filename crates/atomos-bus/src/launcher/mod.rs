// SPDX-License-Identifier: Apache-2.0

//! The bus's launcher, the work of `atomos-bus-launch` (roadmap M22.37,
//! research `dbus-broker.md` §3): the one process of a bus that reads
//! anything -- its socket from systemd, the machine's ID, its connections'
//! control groups -- and the broker's supervisor.
//!
//! 1. **Its socket from systemd.** The bus's listening socket is handed
//!    by systemd's protocol ([`listening`]), exactly one.
//! 2. **The bus compiled.** A GUID drawn at random, the machine's ID read
//!    (`machine-id(5)`), the bus's policy compiled from the machine's files
//!    by the one compiler ([`atomos_bus_policy::compile`]), and the bus's
//!    options made for its scope by the one constructor (`Options::of`),
//!    monitored by anybody on a test image's buses (`--monitored`, the
//!    coordinator's P2). A policy that does not compile stops the launcher
//!    before the broker starts ([`POLICY_REFUSED`]), naming the file, the
//!    line and why; what the compiler set aside is said.
//! 3. **The broker started**, from [`BROKER`] by `pidfd_spawn(3)` with its
//!    end of the controller at descriptor 3, which `ATOMOS_BUS_CONTROLLER`
//!    names, and the journal's stream as its standard error, and nothing
//!    else (`atomos_confinement::launch`), and
//!    told the bus ([`Command::Start`]).
//! 4. **Each connection judged** as the broker hands it over
//!    ([`Report::Connected`]): its process's unit read through
//!    `atomos-peer` ([`identity::judged`]), the verdict handed back.
//! 5. **The policy compiled again** on `SIGHUP` and on a `ReloadConfig`
//!    ([`Report::ReloadAsked`]), and handed over ([`Command::Configure`]);
//!    where it does not compile, the bus keeps the one it has and is told
//!    why ([`Command::Unconfigured`]), as `dbus-daemon` keeps its
//!    configuration over a reload that fails.
//! 6. **A person's names started** (decision 0228, amended 2026-12-26):
//!    a person's bus -- `session <uid>` -- may start the names the
//!    image's service files make activatable, compiled with its policy,
//!    each as the person's unit of the system's manager; the broker asks
//!    each name's start ([`Report::ActivationAsked`]), and the launcher
//!    starts it by `StartUnit` and says a start that failed
//!    ([`Command::ActivationFailed`]) -- [`activation`]. The system bus
//!    starts none until roadmap M22.39's first part (07-busimages1).
//! 7. **One life.** The launcher ends once the broker has, with
//!    [`BROKER_ENDED`], for its unit to be started again; `SIGTERM` and
//!    `SIGINT` end the broker and then the launcher, with nought. The
//!    broker ends with the launcher: the thread that started it ends it
//!    by `SIGKILL`, and its controller closes.
//!
//! It holds no capability and needs none: it reads the machine's ID, the
//! bus's policy and the accounts it names, its own `fdinfo`, and `/proc/<pid>/cgroup` of each connection's process --
//! any user's, so that the machine's processes must be visible to it. A
//! unit's `ProtectProc=invisible` (a `/proc` mounted `hidepid=`) hides
//! every other user's, and every connection of another user would be
//! refused: its unit keeps them visible, as the keyring's does, saying why
//! ([`MACHINE_PROCESSES`]) where the image's audit reads it, and the
//! launcher refuses to start where they are hidden ([`HIDDEN`]), rather
//! than serve a bus that serves nobody else. Reading a process's group by
//! its pidfd alone (`PIDFD_GET_INFO`, Linux 6.13) ends the need (roadmap
//! M22.309).

pub mod activation;
pub mod listening;

use std::ffi::{OsStr, OsString};
use std::os::fd::{AsFd as _, BorrowedFd, OwnedFd, RawFd};
use std::path::Path;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use atomos_bus_policy::{self as policy, Accounts, Scope, SetAside, Tree};
use atomos_confinement::launch::{Helper, Program};
use atomos_dbus::authentication::Guid;
use atomos_dbus::connection::Error as ConnectionError;
use atomos_dbus::peer_to_peer::PeerConnection;
use atomos_journal::message::bus::{
    BUS_BROKER_ENDED, BUS_CONTROLLER_FAILED, BUS_NAME_NOT_STARTED, BUS_NAME_STARTED,
    BUS_NAME_STARTING, BUS_NAMES_LEFT_OUT, BUS_NOT_STARTED, BUS_POLICY_COMPILED_AGAIN,
    BUS_POLICY_NOT_TAKEN, BUS_POLICY_SET_ASIDE, BUS_PROCESSES_HIDDEN, BUS_SERVED,
    BUS_STARTED_WRONGLY, BUS_STOPPED,
};
use atomos_journal::{Journal, Priority};
use atomos_syscall::event::{PollFd, PollFlags, poll};
use atomos_syscall::fs::{OFlags, fcntl_getfl, fcntl_setfl};
use atomos_syscall::net::{AddressFamily, SocketType, Waiting, socketpair_waiting};
use atomos_syscall::signal::{self, Masking, SignalSet, SignalfdFlags};
use atomos_syscall::time::Timespec;
use atomos_syscall_process::Errno;
use atomos_syscall_process::process::Signal;

use crate::broker::{Instance, Options};
use crate::controller::{Command, Configuration, Report};
use crate::identity;
use crate::program::{CONTROLLER, PATIENCE};
use activation::{Activatable, Activator, Failure, Outcome};

/// Where an image installs the broker's program: the one table's word, a
/// helper's place.
pub const BROKER: &str = atomos_programs::BUS.path;

/// Where the machine's ID is read (`machine-id(5)`).
pub const MACHINE_ID: &str = "/etc/machine-id";

/// The status the launcher ends with once the broker ended: `EX_SOFTWARE`
/// of sysexits(3), for its unit to start the bus again.
pub const BROKER_ENDED: u8 = 70;

/// The status the launcher ends with where it was started wrongly -- an
/// argument it does not know, no socket from systemd: `EX_USAGE`.
pub const USAGE: u8 = 64;

/// The status the launcher ends with where the broker could not be
/// started or told the bus: `EX_UNAVAILABLE`.
pub const UNSTARTED: u8 = 69;

/// The status the launcher ends with where the machine's processes are
/// hidden from it: `EX_CONFIG` of sysexits(3), its unit being wrong.
pub const HIDDEN: u8 = 78;

/// The status the launcher ends with where the bus's policy does not
/// compile when it starts: `EX_CONFIG`, the machine's files being wrong.
pub const POLICY_REFUSED: u8 = 78;

/// Where the machine's files are read from: its root.
pub const MACHINE: &str = "/";

/// Where the machine's processes are read.
pub const PROCESSES: &str = "/proc";

/// Why the launcher's unit keeps the machine's processes visible -- no
/// `ProtectProc=`, `ProcSubset=pid` kept, no PID namespace of its own --
/// as its `X-AtomosMachinePIDs=` says it, where the image's audit reads
/// it (as the keyring's unit says its own); and what the launcher says
/// where they are hidden.
pub const MACHINE_PROCESSES: &str = "it reads the unit of every connection's process, any user's, \
     from /proc/<pid>/cgroup";

/// Why the launcher could not serve its bus.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// It was started with arguments it does not know.
    #[error("usage: atomos-bus-launch system [--monitored] | session <user ID> [--monitored]")]
    Usage,
    /// systemd handed no socket as its protocol says.
    #[error("the socket systemd handed could not be read")]
    Listening(#[source] listening::Error),
    /// The socket systemd handed could not be taken.
    #[error("the socket systemd handed could not be taken")]
    Taken(#[source] atomos_syscall::io::Inheritance),
    /// The socket systemd handed could not be made not to block.
    #[error("the socket systemd handed could not be made not to block")]
    Blocking(#[source] Errno),
    /// Its signals could not be blocked and read.
    #[error("its signals could not be read")]
    Signals(#[source] Errno),
    /// The bus's GUID could not be drawn.
    #[error("its GUID could not be drawn")]
    Guid(#[source] Errno),
    /// The controller's socket pair could not be made.
    #[error("its controller could not be made")]
    Pair(#[source] Errno),
    /// The bus's policy does not compile.
    #[error("its policy does not compile")]
    Policy(#[source] policy::Error),
    /// The broker's program could not be started.
    #[error("its broker could not be started")]
    Broker(#[source] atomos_confinement::launch::Error),
    /// The controller failed: the broker did not authenticate, or took
    /// no message.
    #[error("its controller failed")]
    Controller(#[source] ConnectionError),
    /// A command could not be written.
    #[error("a command could not be written")]
    Command(#[source] crate::controller::Error),
}

/// How the broker's end is said where it closed its controller and was not
/// seen to end within [`PATIENCE`].
const CLOSED: &str = "it closed its controller";

/// Which bus a launcher serves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Bus {
    /// The machine's system bus.
    System,
    /// The session bus of the person of user ID `person`, whose names it
    /// starts as the person's units.
    Session {
        /// The person's user ID.
        person: u32,
    },
}

impl Bus {
    /// Its scope, which its policy is compiled for.
    #[must_use]
    pub const fn scope(self) -> Scope {
        match self {
            Self::System => Scope::System,
            Self::Session { .. } => Scope::Session,
        }
    }
}

/// What the launcher is started with: its bus, and whether it is a test
/// image's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Launch {
    /// Which bus.
    pub bus: Bus,
    /// Whether anybody may monitor it: a test image's bus (P2).
    pub monitored: bool,
}

impl Launch {
    /// The launch `arguments` -- after the program's name -- say:
    /// `system`, or `session` and the person's user ID in decimal digits
    /// (its unit's instance, `%i`), then `--monitored` where it is a test
    /// image's bus.
    ///
    /// # Errors
    ///
    /// [`Error::Usage`] for any other.
    pub fn read(arguments: &[OsString]) -> Result<Self, Error> {
        let words: Vec<Option<&str>> = arguments.iter().map(|argument| argument.to_str()).collect();
        let (bus, monitored) = match words.as_slice() {
            [Some("system"), rest @ ..] => (Some(Bus::System), rest),
            [Some("session"), Some(person), rest @ ..] => {
                (user_id(person).map(|person| Bus::Session { person }), rest)
            }
            _ => (None, &[][..]),
        };
        let monitored = match monitored {
            [] => Some(false),
            [Some("--monitored")] => Some(true),
            _ => None,
        };
        bus.zip(monitored)
            .map(|(bus, monitored)| Self { bus, monitored })
            .ok_or(Error::Usage)
    }

    /// The bus's options for `instance`, its policy compiled from the
    /// files of the machine whose root is `machine`; and what the compiler
    /// set aside.
    ///
    /// # Errors
    ///
    /// [`Error::Policy`] where the policy does not compile.
    pub fn compiled(
        self,
        instance: Instance,
        machine: &Path,
    ) -> Result<(Options, Vec<SetAside>), Error> {
        let files = Tree {
            root: machine.to_owned(),
        };
        let compiled = Accounts::read(&files)
            .and_then(|accounts| policy::compile(self.bus.scope(), &files, &accounts))
            .map_err(Error::Policy)?;
        let options = Options::of(self.bus.scope(), instance, compiled.policy);
        let options = if self.monitored {
            options.monitored()
        } else {
            options
        };
        Ok((options, compiled.set_aside))
    }

    /// The names the bus may start, compiled from the service files in
    /// `services`: a person's bus's; none for the system bus, until roadmap
    /// M22.39's first part.
    #[must_use]
    pub fn activatable(self, services: &Path) -> Activatable {
        match self.bus {
            Bus::System => Activatable::default(),
            Bus::Session { person } => activation::compiled(services, person),
        }
    }
}

/// The user ID `word` says: decimal digits alone, as a unit's instance
/// names it.
fn user_id(word: &str) -> Option<u32> {
    word.bytes()
        .all(|byte| byte.is_ascii_digit())
        .then(|| word.parse().ok())
        .flatten()
}

/// Where the launcher reads and asks what its bus needs of the machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Places<'a> {
    /// The root of the machine whose files the bus's policy is compiled
    /// from: its `dbus-1` directories and the accounts they name.
    pub machine: &'a Path,
    /// Where each connection's process is read.
    pub processes: &'a Path,
    /// Where a person's bus's service files are.
    pub services: &'a Path,
    /// The system bus's address, where the system's manager is asked to
    /// start a name's unit.
    pub system_bus: &'a str,
}

impl Places<'static> {
    /// The machine's own.
    #[must_use]
    pub fn machine() -> Self {
        Self {
            machine: Path::new(MACHINE),
            processes: Path::new(PROCESSES),
            services: Path::new(activation::SERVICES),
            system_bus: atomos_dbus::address::SYSTEM_BUS,
        }
    }
}

/// The machine's ID `text` says (`machine-id(5)`): 32 lowercase
/// hexadecimal digits and a newline, read by the one reader
/// (`atomos_uuid::MachineId`); `None` for anything else, as for a machine
/// that has none yet (`uninitialized`) or one of all noughts, which systemd
/// reads as none.
#[must_use]
pub fn machine_id(text: &str) -> Option<String> {
    atomos_uuid::MachineId::read(text)
        .ok()
        .map(|id| id.to_string())
}

/// The launcher's program: its arguments and the socket systemd handed it
/// read from the process, the broker at `broker` started and supervised,
/// the machine read and asked at `places` -- [`Places::machine`] but in a
/// test --, its journal on standard error. The status it ends with.
#[expect(
    clippy::disallowed_methods,
    reason = "its journal lines go to standard error, which the unit that runs it reads: the one place it speaks (CONTRIBUTING.md §6b, §5d rule 27)"
)]
pub fn main(broker: &Path, places: Places<'_>) -> ExitCode {
    let mut stream = std::io::stderr();
    let journal: &mut dyn Journal = &mut stream;
    let arguments: Vec<OsString> = std::env::args_os().skip(1).collect();
    let launch = match Launch::read(&arguments) {
        Ok(launch) => launch,
        Err(usage) => {
            journal.say(Priority::Error, &BUS_STARTED_WRONGLY, usage);
            return ExitCode::from(USAGE);
        }
    };
    let variable = |name: &str| std::env::var(name).ok();
    let handed = listening::read(
        variable("LISTEN_PID").as_deref(),
        variable("LISTEN_FDS").as_deref(),
        variable("LISTEN_FDNAMES").as_deref(),
        std::process::id(),
    )
    .map_err(Error::Listening)
    .and_then(|()| atomos_syscall::io::take_inherited(&[]).map_err(Error::Taken))
    .and_then(|mut handed| {
        handed
            .listening()
            .into_iter()
            .next()
            .map(|(_, socket)| socket)
            .ok_or(Error::Listening(listening::Error::Unhanded))
    });
    match handed {
        Ok(listener) => ExitCode::from(run(launch, listener, broker, places, journal)),
        Err(why) => {
            journal.say(
                Priority::Error,
                &BUS_STARTED_WRONGLY,
                atomos_error::said(&why),
            );
            ExitCode::from(USAGE)
        }
    }
}

/// The bus `launch` names, on `listener`, served by the broker at `broker`
/// until either ends, the machine read and asked at `places` -- its
/// policy compiled from the files under `places.machine`; what the
/// launcher does said to `journal`. The status the launcher ends with: at
/// once [`HIDDEN`] where the machine's processes are hidden -- where it
/// cannot read the group of process 1, the service manager, another user's
/// on every machine but a test's -- and [`POLICY_REFUSED`] where the bus's
/// policy does not compile.
pub fn run(
    launch: Launch,
    listener: OwnedFd,
    broker: &Path,
    places: Places<'_>,
    journal: &mut dyn Journal,
) -> u8 {
    if std::fs::File::open(places.processes.join("1").join("cgroup")).is_err() {
        journal.say(
            Priority::Error,
            &BUS_PROCESSES_HIDDEN,
            format_args!(
                "the machine's processes are hidden from the launcher (hidepid=, ProtectProc=): \
                 {MACHINE_PROCESSES}, and would refuse every other user's connection; its unit \
                 keeps them visible"
            ),
        );
        return HIDDEN;
    }
    let activatable = launch.activatable(places.services);
    let (signals, instance, options, mut helper, connection) = match prepared(
        launch,
        &activatable,
        listener,
        broker,
        places.machine,
        journal,
    ) {
        Ok(prepared) => prepared,
        Err(why) => {
            journal.say(
                Priority::Error,
                &BUS_NOT_STARTED,
                format_args!("the bus could not be started: {}", atomos_error::said(&why)),
            );
            return if matches!(why, Error::Policy(_)) {
                POLICY_REFUSED
            } else {
                UNSTARTED
            };
        }
    };
    journal.say(
        Priority::Info,
        &BUS_SERVED,
        format_args!(
            "the {} bus is served by its broker, monitored by {:?}",
            launch.bus.scope().word(),
            options.monitoring
        ),
    );
    let mut supervised = Supervised {
        launch,
        instance,
        connection,
        places,
        activatable,
        activator: Activator::new(places.system_bus.to_owned()),
        journal,
    };
    supervised.say_left_out();
    let status = supervised.supervise(&mut helper, &signals);
    let _ = helper.end();
    status
}

/// What a bus is served with, made: the launcher's signals, the bus's
/// instance and options, and its broker, started and told the bus.
type Prepared = (OwnedFd, Instance, Options, Helper, PeerConnection);

/// The bus `launch` names on `listener` prepared, starting the names
/// `activatable` holds, its policy compiled from the files of `machine`
/// -- what was set aside said to `journal` -- its broker the program at
/// `broker`.
fn prepared(
    launch: Launch,
    activatable: &Activatable,
    listener: OwnedFd,
    broker: &Path,
    machine: &Path,
    journal: &mut dyn Journal,
) -> Result<Prepared, Error> {
    // The broker accepts on it without blocking, and its filter refuses
    // the `fcntl` that would make it so (decision 0139): the launcher makes
    // it so before it hands it over.
    let status = fcntl_getfl(&listener).map_err(Error::Blocking)?;
    fcntl_setfl(&listener, status | OFlags::NONBLOCK).map_err(Error::Blocking)?;
    // Blocked before any thread is made, so that every thread of the
    // launcher has them blocked and the signalfd alone reads them.
    let signals = blocked().map_err(Error::Signals)?;
    let mut guid = [0; 16];
    atomos_syscall_process::random::fill(&mut guid).map_err(Error::Guid)?;
    let instance = Instance {
        guid: Guid::new(guid),
        machine_id: std::fs::read_to_string(MACHINE_ID)
            .ok()
            .and_then(|text| machine_id(&text)),
        own_uid: atomos_syscall::process::getuid().as_raw(),
        own_pid: std::process::id(),
    };
    let (compiled, set_aside) = launch.compiled(instance.clone(), machine)?;
    said_aside(journal, &set_aside);
    let options = Options {
        activatable: activatable.units.keys().cloned().collect(),
        ..compiled
    };
    let (helper, mut connection) = started(broker, instance.guid)?;
    let start = Command::Start {
        listener,
        guid: instance.guid,
        machine_id: instance.machine_id.clone(),
        configuration: Configuration::of(&options),
    };
    // A broker that cannot be told the bus is ended as its helper is
    // dropped.
    told(&mut connection, start)?;
    Ok((signals, instance, options, helper, connection))
}

/// What the compiler set aside, each said to `journal`.
fn said_aside(journal: &mut dyn Journal, set_aside: &[SetAside]) {
    for aside in set_aside {
        journal.say(
            Priority::Notice,
            &BUS_POLICY_SET_ASIDE,
            format_args!("{aside}"),
        );
    }
}

/// `SIGHUP`, `SIGTERM` and `SIGINT` blocked, and a signalfd that reads
/// them.
fn blocked() -> Result<OwnedFd, Errno> {
    let set = SignalSet::empty()
        .with(Signal::HUP)?
        .with(Signal::TERM)?
        .with(Signal::INT)?;
    signal::pthread_sigmask(Masking::Block, set)?;
    signal::signalfd(set, SignalfdFlags::NONBLOCK | SignalfdFlags::CLOEXEC)
}

/// The broker at `broker` started with its end of a new controller, and
/// the launcher's end authenticated, as the server `guid`.
#[expect(
    clippy::disallowed_methods,
    reason = "the broker's standard error is the launcher's own, handed on as the journal's stream the unit reads (CONTRIBUTING.md §6b, §5d rule 27)"
)]
fn started(broker: &Path, guid: Guid) -> Result<(Helper, PeerConnection), Error> {
    // Not blocking from its creation: the broker's filter refuses the
    // `fcntl` that would make its end so after (decision 0139).
    let (ours, theirs) = socketpair_waiting(
        AddressFamily::UNIX,
        SocketType::STREAM,
        None,
        Waiting::Returns,
    )
    .map_err(Error::Pair)?;
    let standard_error = std::io::stderr();
    let environment = crate::program::environment();
    let environment: Vec<&OsStr> = environment.iter().map(OsString::as_os_str).collect();
    let descriptors: [(BorrowedFd<'_>, RawFd); 2] =
        [(theirs.as_fd(), CONTROLLER), (standard_error.as_fd(), 2)];
    let helper = Helper::start(&Program {
        path: broker,
        arguments: &[],
        descriptors: &descriptors,
        environment: &environment,
    })
    .map_err(Error::Broker)?;
    drop(theirs);
    // A broker that does not authenticate is ended as its helper is
    // dropped.
    let connection = PeerConnection::accept(ours, guid, PATIENCE).map_err(Error::Controller)?;
    Ok((helper, connection))
}

/// `command` sent to the broker.
fn told(connection: &mut PeerConnection, command: Command) -> Result<(), Error> {
    let message = command.message().map_err(Error::Command)?;
    connection
        .send(&message, PATIENCE)
        .map(|_| ())
        .map_err(Error::Controller)
}

/// The launcher supervising its broker.
struct Supervised<'a> {
    launch: Launch,
    instance: Instance,
    connection: PeerConnection,
    /// Where the machine is read and asked.
    places: Places<'a>,
    /// The names the bus may start, as last compiled.
    activatable: Activatable,
    /// The way to the system's manager.
    activator: Activator,
    journal: &'a mut dyn Journal,
}

/// What a wait of the launcher's found.
enum Woken {
    /// The system's manager answered, or a manager gone from the bus is
    /// waited for no more.
    Manager,
    /// The broker said something, or closed the controller.
    Controller,
    /// The broker ended.
    Ended,
    /// A signal came.
    Signal,
}

impl Supervised<'_> {
    /// The broker `helper` supervised until it or the launcher ends, the
    /// signals read from `signals`: the status the launcher ends with.
    fn supervise(&mut self, helper: &mut Helper, signals: &OwnedFd) -> u8 {
        loop {
            match self.wait(helper.pidfd(), signals.as_fd()) {
                // `SIGHUP` compiles the policy again; `SIGTERM` and
                // `SIGINT`, the others the signalfd reads, stop the bus --
                // as would a read that failed, which the wait's readiness
                // rules out.
                Ok(Woken::Signal) => {
                    if signal::signalfd_read(signals) == Ok(Signal::HUP) {
                        self.compile_again("SIGHUP");
                    } else {
                        self.journal.say(
                            Priority::Info,
                            &BUS_STOPPED,
                            "the bus is stopped, and its broker with it",
                        );
                        return 0;
                    }
                }
                Ok(Woken::Manager) if self.outcomes() => {}
                Ok(Woken::Controller) if self.reports() => {}
                // The broker ended or closed its controller -- or the wait
                // failed, leaving nothing to supervise by: the unit starts
                // the bus again.
                Ok(Woken::Ended | Woken::Controller | Woken::Manager) | Err(_) => {
                    return self.ended(helper);
                }
            }
        }
    }

    /// Waits for the controller, the broker's end, a signal or the
    /// system's manager -- not at all where the manager's answer is here
    /// already, and no longer than the starts may wait for a manager gone
    /// from the bus ([`Activator::timeout`]), which the wait's end hands to
    /// the activator.
    fn wait(&self, pidfd: BorrowedFd<'_>, signals: BorrowedFd<'_>) -> Result<Woken, Errno> {
        if self.activator.pending() {
            return Ok(Woken::Manager);
        }
        let mut descriptors = vec![
            PollFd::new(&pidfd, PollFlags::IN),
            PollFd::new(&signals, PollFlags::IN),
            PollFd::new(&self.connection, PollFlags::IN),
        ];
        let manager = self.activator.descriptor();
        descriptors.extend(
            manager
                .as_ref()
                .map(|manager| PollFd::new(manager, PollFlags::IN)),
        );
        let timeout = self.activator.timeout(Instant::now()).map(Timespec::from);
        poll(&mut descriptors, timeout.as_ref())?;
        let woken = |index: usize| {
            descriptors
                .get(index)
                .is_some_and(|descriptor| !descriptor.revents().is_empty())
        };
        Ok(if woken(0) {
            Woken::Ended
        } else if woken(1) {
            Woken::Signal
        } else if woken(2) {
            Woken::Controller
        } else {
            Woken::Manager
        })
    }

    /// The broker's end, said: the status the launcher ends with.
    fn ended(&mut self, helper: &mut Helper) -> u8 {
        let status = helper.wait_within(PATIENCE).ok().flatten();
        let how = status.map_or_else(|| CLOSED.to_owned(), |status| format!("{status:?}"));
        self.journal.say(
            Priority::Error,
            &BUS_BROKER_ENDED,
            format_args!("the bus's broker ended: {how}"),
        );
        BROKER_ENDED
    }

    /// Every report the broker sent handled: whether the broker is still
    /// there.
    fn reports(&mut self) -> bool {
        loop {
            let message = match self.connection.receive(Duration::ZERO) {
                Ok(Some(message)) => message,
                Ok(None) => return true,
                Err(ConnectionError::Closed) => return false,
                Err(error) => {
                    let why = atomos_error::said(&error);
                    self.journal.say(
                        Priority::Error,
                        &BUS_CONTROLLER_FAILED,
                        format_args!("the controller failed: {why}"),
                    );
                    return false;
                }
            };
            match Report::read(message) {
                Ok(Report::Connected { peer, pidfd, .. }) => {
                    let command = match identity::placed(&pidfd, self.places.processes) {
                        Ok(identity) => Command::Identified { peer, identity },
                        Err(refusal) => Command::Unidentified {
                            peer,
                            why: atomos_error::said(&refusal),
                        },
                    };
                    if !self.tell(command) {
                        return false;
                    }
                }
                Ok(Report::ReloadAsked) => self.compile_again("ReloadConfig"),
                Ok(Report::ActivationAsked { name }) => {
                    if !self.activate(&name) {
                        return false;
                    }
                }
                Err(error) => {
                    let why = atomos_error::said(&error);
                    self.journal.say(
                        Priority::Error,
                        &BUS_CONTROLLER_FAILED,
                        format_args!("the broker sent {why}"),
                    );
                    return false;
                }
            }
        }
    }

    /// `name` started, as the broker asked: its unit's start asked of the
    /// system's manager, what came of it told the broker as it comes
    /// ([`Supervised::outcomes`]); a name the launcher does not start
    /// failed at once. Whether the broker is still there.
    fn activate(&mut self, name: &str) -> bool {
        let Some(unit) = self.activatable.units.get(name).cloned() else {
            return self.failed(name, Failure::unknown(name));
        };
        self.journal.say(
            Priority::Info,
            &BUS_NAME_STARTING,
            format_args!("the name {name} is started by its unit {unit}"),
        );
        self.activator.start(name, &unit);
        true
    }

    /// What came of the starts, each told the broker: one whose job ran to
    /// its end started, one that failed with why. Whether the broker is
    /// still there.
    fn outcomes(&mut self) -> bool {
        for outcome in self.activator.outcomes() {
            let told = match outcome {
                Outcome::Started { name, unit } => {
                    self.journal.say(
                        Priority::Info,
                        &BUS_NAME_STARTED,
                        format_args!("the unit {unit} that owns {name} started"),
                    );
                    self.tell(Command::ActivationStarted { name })
                }
                Outcome::Failed { name, failure } => self.failed(&name, failure),
            };
            if !told {
                return false;
            }
        }
        true
    }

    /// The start of `name` failed, for `failure`: said, and told the
    /// broker. Whether the broker was told.
    fn failed(&mut self, name: &str, failure: Failure) -> bool {
        self.journal.say(
            Priority::Warning,
            &BUS_NAME_NOT_STARTED,
            format_args!(
                "the name {name} could not be started, {}: {}",
                failure.error.word(),
                failure.text
            ),
        );
        self.tell(Command::ActivationFailed {
            name: name.to_owned(),
            error: failure.error,
            text: failure.text,
        })
    }

    /// What compiling the names the bus may start left out, each said.
    fn say_left_out(&mut self) {
        for line in &self.activatable.left_out {
            self.journal
                .say(Priority::Warning, &BUS_NAMES_LEFT_OUT, line);
        }
    }

    /// The policy compiled again, as `asker` asked, and handed to the
    /// broker -- the names the bus may start among it; where it does not
    /// compile, the broker told so, and why, and both keep what they have.
    fn compile_again(&mut self, asker: &str) {
        let (compiled, set_aside) = match self
            .launch
            .compiled(self.instance.clone(), self.places.machine)
        {
            Ok(compiled) => compiled,
            Err(why) => {
                let why = atomos_error::said(&why);
                self.journal.say(
                    Priority::Error,
                    &BUS_POLICY_NOT_TAKEN,
                    format_args!(
                        "the bus's policy, compiled again as {asker} asked, is not taken, and \
                         the bus keeps the one it has: {why}"
                    ),
                );
                self.tell(Command::Unconfigured(why));
                return;
            }
        };
        said_aside(self.journal, &set_aside);
        let before = std::mem::replace(
            &mut self.activatable,
            self.launch.activatable(self.places.services),
        );
        // Said again only where it changed: a caller that asks again and
        // again does not fill the journal.
        if self.activatable.left_out != before.left_out {
            self.say_left_out();
        }
        let options = Options {
            activatable: self.activatable.units.keys().cloned().collect(),
            ..compiled
        };
        if self.tell(Command::Configure(Configuration::of(&options))) {
            self.journal.say(
                Priority::Info,
                &BUS_POLICY_COMPILED_AGAIN,
                format_args!("the bus's policy was compiled again, as {asker} asked"),
            );
        }
    }

    /// `command` sent to the broker: whether it was.
    fn tell(&mut self, command: Command) -> bool {
        match told(&mut self.connection, command) {
            Ok(()) => true,
            Err(why) => {
                self.journal.say(
                    Priority::Error,
                    &BUS_CONTROLLER_FAILED,
                    format_args!("the broker could not be told: {}", atomos_error::said(&why)),
                );
                false
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;
    use std::io::Write as _;
    use std::os::fd::{AsFd as _, OwnedFd};
    use std::os::unix::net::UnixStream;
    use std::rc::Rc;

    use atomos_dbus::authentication::Guid;
    use atomos_dbus::peer_to_peer::PeerConnection;

    use super::{Activator, Bus, Launch, Places, Supervised, Woken, machine_id};
    use crate::broker::{Instance, Monitoring, PeerId};
    use crate::controller::{Command, Configuration, Report};
    use crate::program::PATIENCE;

    /// A launcher supervising the broker at the other end of a controller:
    /// the launcher, and the broker's end, which the test plays.
    fn supervised(journal: &mut Vec<u8>) -> (Supervised<'_>, PeerConnection) {
        let (ours, theirs) = UnixStream::pair().expect("a pair");
        // Not blocking, as the launcher makes the broker's end.
        theirs.set_nonblocking(true).expect("not blocking");
        let broker = std::thread::spawn(move || {
            PeerConnection::client(OwnedFd::from(theirs), PATIENCE).expect("authenticated")
        });
        let guid = Guid::new([6; 16]);
        let connection =
            PeerConnection::accept(OwnedFd::from(ours), guid, PATIENCE).expect("accepted");
        let supervised = Supervised {
            launch: Launch {
                bus: Bus::Session { person: 1000 },
                monitored: false,
            },
            instance: Instance {
                guid,
                machine_id: None,
                own_uid: 1000,
                own_pid: 1,
            },
            connection,
            places: Places {
                machine: std::path::Path::new("/nonexistent/the-test-s-machine"),
                ..Places::machine()
            },
            activatable: super::Activatable::default(),
            activator: Activator::new(Places::machine().system_bus.to_owned()),
            journal,
        };
        (supervised, broker.join().expect("the broker's thread"))
    }

    /// Requirement: a broker that says what is none of its reports, or
    /// that cannot be told its verdicts, is taken for ended -- its unit
    /// starts the bus again (roadmap M22.37, one life). Technique: fault
    /// injection, each way the controller fails the launcher. Oracle: the
    /// journal's line and the launcher's answer.
    #[test]
    fn a_broker_that_breaks_its_controller_is_taken_for_ended() {
        // Bytes of no message.
        let mut journal = Vec::new();
        let (mut launcher, broker) = supervised(&mut journal);
        let mut raw = std::fs::File::from(broker.as_fd().try_clone_to_owned().expect("a copy"));
        raw.write_all(b"no message at all").expect("written");
        assert!(!launcher.reports());
        drop(launcher);
        assert!(String::from_utf8_lossy(&journal).contains("the controller failed"));
        // A command of the launcher's, from the broker.
        let mut journal = Vec::new();
        let (mut launcher, mut broker) = supervised(&mut journal);
        let configure = Command::Configure(Configuration::of(
            &launcher
                .launch
                .compiled(launcher.instance.clone(), launcher.places.machine)
                .expect("compiled")
                .0,
        ));
        broker
            .send(&configure.message().expect("Configure"), PATIENCE)
            .expect("sent");
        assert!(!launcher.reports());
        drop(launcher);
        assert!(String::from_utf8_lossy(&journal).contains("the broker sent"));
        // A connection, a reload, and a start of a name the launcher does
        // not start, reported by a broker gone before its answer: the
        // verdict, the policy and the failure cannot be told.
        for report in [
            Report::Connected {
                peer: PeerId::new(1),
                uid: 1000,
                pidfd: Rc::new(OwnedFd::from(UnixStream::pair().expect("a pair").0)),
            },
            Report::ReloadAsked,
            Report::ActivationAsked {
                name: "org.example.Gone".to_owned(),
            },
        ] {
            let mut journal = Vec::new();
            let (mut launcher, mut broker) = supervised(&mut journal);
            broker
                .send_lending(
                    &report.message().expect("a report"),
                    &report.fds(),
                    PATIENCE,
                )
                .expect("sent");
            drop(broker);
            let goes_on = launcher.reports();
            drop(launcher);
            let said = String::from_utf8_lossy(&journal);
            assert!(said.contains("the broker could not be told"), "{said}");
            assert!(!goes_on, "a broker gone is taken for ended");
        }
    }

    /// Requirement: the broker's end wakes the launcher's wait as its end,
    /// a start's outcome waiting wakes it at once, and an outcome a broker
    /// gone cannot be told ends the supervision -- its unit starts the bus
    /// again (roadmap M22.37, one life; decision 0228, amended 2026-12-26).
    /// Technique: fault injection, the broker's process ended and its
    /// controller closed. Oracle: the wait's answer, the journal's lines
    /// and the launcher's answer.
    #[test]
    fn a_broker_gone_is_seen_by_the_wait_and_by_a_start_s_outcome() {
        let mut journal = Vec::new();
        let (mut launcher, broker) = supervised(&mut journal);
        // The broker's process ended: its descriptor readable, no signal.
        let (ended, gone) = UnixStream::pair().expect("a pair");
        drop(gone);
        let (signals, _quiet) = UnixStream::pair().expect("a pair");
        assert!(matches!(
            launcher.wait(ended.as_fd(), signals.as_fd()),
            Ok(Woken::Ended)
        ));
        // A start that fails at once: its outcome waits, and is told a
        // broker gone.
        launcher.activator = Activator::new(atomos_testkit::bus::CLOSED.to_owned());
        launcher.activator.start("org.example.A", "a@1000.service");
        assert!(matches!(
            launcher.wait(ended.as_fd(), signals.as_fd()),
            Ok(Woken::Manager)
        ));
        drop(broker);
        assert!(!launcher.outcomes(), "a broker gone is taken for ended");
        drop(launcher);
        let said = String::from_utf8_lossy(&journal);
        assert!(
            said.contains("the name org.example.A could not be started"),
            "{said}"
        );
        assert!(said.contains("the broker could not be told"), "{said}");
    }

    fn words(words: &[&str]) -> Vec<OsString> {
        words.iter().map(OsString::from).collect()
    }

    /// Requirement: the launcher is told its bus, and whether it is a test
    /// image's, by its arguments alone (roadmap M22.37, P2). Technique:
    /// partition, every valid form and the invalid classes. Oracle: the
    /// usage.
    #[test]
    fn the_launcher_is_told_its_bus_and_whether_it_is_a_test_image_s() {
        assert_eq!(
            Launch::read(&words(&["system"])).ok(),
            Some(Launch {
                bus: Bus::System,
                monitored: false
            })
        );
        assert_eq!(
            Launch::read(&words(&["system", "--monitored"])).ok(),
            Some(Launch {
                bus: Bus::System,
                monitored: true
            })
        );
        assert_eq!(
            Launch::read(&words(&["session", "1000"])).ok(),
            Some(Launch {
                bus: Bus::Session { person: 1000 },
                monitored: false
            })
        );
        assert_eq!(
            Launch::read(&words(&["session", "4294967295", "--monitored"])).ok(),
            Some(Launch {
                bus: Bus::Session { person: u32::MAX },
                monitored: true
            })
        );
        for refused in [
            &[][..],
            &["user"][..],
            &["session"][..],
            &["session", "--monitored"][..],
            &["session", "+1000"][..],
            &["session", "4294967296"][..],
            &["session", ""][..],
            &["system", "1000"][..],
            &["--monitored", "system"][..],
            &["system", "--monitored", "x"][..],
            &["system", "-m"][..],
        ] {
            assert_eq!(
                Launch::read(&words(refused)).map_err(|error| error.to_string()),
                Err(
                    "usage: atomos-bus-launch system [--monitored] | session <user ID> [--monitored]"
                        .to_owned()
                ),
                "{refused:?}"
            );
        }
    }

    /// Requirement: a release's buses are monitored as P2 says, a test
    /// image's by anybody. Technique: decision table, scope by image.
    /// Oracle: P2.
    #[test]
    fn a_test_image_s_bus_is_compiled_monitored_and_a_release_s_as_p2_says() {
        let instance = Instance {
            guid: Guid::new([1; 16]),
            machine_id: None,
            own_uid: 0,
            own_pid: 1,
        };
        for (bus, release) in [
            (Bus::System, Monitoring::Superuser),
            (Bus::Session { person: 1000 }, Monitoring::Refused),
        ] {
            let plain = Launch {
                bus,
                monitored: false,
            };
            let nothing = std::path::Path::new("/nonexistent/the-test-s-machine");
            let compiled = |launch: Launch| {
                launch
                    .compiled(instance.clone(), nothing)
                    .expect("compiled")
                    .0
                    .monitoring
            };
            assert_eq!(compiled(plain), release);
            let tested = Launch {
                bus,
                monitored: true,
            };
            assert_eq!(compiled(tested), Monitoring::Permitted);
        }
    }

    /// Verifies: REQ-BOOT-232. Technique: partition, boundary (31, 32, 33
    /// digits; all noughts). Oracle: specification (machine-id(5), and
    /// systemd, which reads all noughts as no ID).
    /// The machine's ID is read as machine-id(5) writes it.
    #[test]
    fn the_machine_s_id_is_32_lowercase_hexadecimal_digits_not_all_noughts() {
        let id = "0123456789abcdef0123456789abcdef";
        assert_eq!(machine_id(&format!("{id}\n")).as_deref(), Some(id));
        assert_eq!(machine_id(id).as_deref(), Some(id));
        for refused in [
            "uninitialized\n",
            "",
            "0123456789ABCDEF0123456789ABCDEF\n",
            "0123456789abcdef0123456789abcde\n",
            "0123456789abcdef0123456789abcdef0\n",
            "00000000000000000000000000000000\n",
        ] {
            assert_eq!(machine_id(refused), None, "{refused:?}");
        }
    }
}
