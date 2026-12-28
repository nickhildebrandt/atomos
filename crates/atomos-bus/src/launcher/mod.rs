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
//! 8. **One loop, which sleeps over nothing read.** The launcher waits on
//!    atomos-serving's service loop (decision 0136 point 2, on decision
//!    0149's loop), which tells the service manager it is ready and alive
//!    and ends on `SIGTERM` and `SIGINT`: the broker's end by its pidfd,
//!    `SIGHUP`, and the controller and the system's manager each as the
//!    loop's source of a D-Bus connection (`atomos_dbus::waiting::Source`),
//!    which the loop dispatches without a wait while the connection holds a
//!    message read already -- a report read with the end of the
//!    authentication, a job's end read with a call's answer -- that its
//!    socket will never tell (decision 0150, amended 2026-12-29). What a
//!    wait found is handled in one turn, the broker's end first, then
//!    `SIGHUP`, the controller and the manager.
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

use std::cell::RefCell;
use std::convert::Infallible;
use std::ffi::{OsStr, OsString};
use std::ops::ControlFlow;
use std::os::fd::{AsFd as _, BorrowedFd, OwnedFd, RawFd};
use std::path::Path;
use std::process::ExitCode;
use std::rc::Rc;
use std::time::Duration;

use atomos_bus_policy::{self as policy, Accounts, Scope, SetAside, Tree};
use atomos_confinement::launch::{Helper, Program};
use atomos_dbus::authentication::Guid;
use atomos_dbus::connection::{Connection, Error as ConnectionError};
use atomos_dbus::peer_to_peer::PeerConnection;
use atomos_dbus::waiting::Source;
use atomos_event_loop::{Generic, LoopHandle, PostAction, RegistrationToken, Signals};
use atomos_journal::message::bus::{
    BUS_BROKER_ENDED, BUS_CONTROLLER_FAILED, BUS_LOOP_FAILED, BUS_NAME_NOT_STARTED,
    BUS_NAME_STARTED, BUS_NAME_STARTING, BUS_NAMES_LEFT_OUT, BUS_NOT_STARTED,
    BUS_POLICY_COMPILED_AGAIN, BUS_POLICY_NOT_TAKEN, BUS_POLICY_SET_ASIDE, BUS_PROCESSES_HIDDEN,
    BUS_SERVED, BUS_STARTED_WRONGLY, BUS_STOPPED,
};
use atomos_journal::notify::{Supervisor, Systemd};
use atomos_journal::{Journal, Priority};
use atomos_serving::{Ended, Service};
use atomos_syscall::fs::{OFlags, fcntl_getfl, fcntl_setfl};
use atomos_syscall::net::{AddressFamily, SocketType, Waiting, socketpair_waiting};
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
    /// Its loop, or the source of its signals, could not be made.
    #[error("its loop could not be made")]
    Loop(#[source] atomos_serving::Error),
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
        Ok(listener) => ExitCode::from(run(
            launch,
            listener,
            broker,
            places,
            journal,
            &mut Systemd::of_the_process(),
        )),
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
/// launcher does said to `journal`, and the service manager told it is
/// ready, alive and stopping through `supervisor`. The status the launcher
/// ends with: at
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
    supervisor: &mut dyn Supervisor,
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
    let (mut service, instance, options, mut helper, connection) = match prepared(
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
        connection: Rc::new(RefCell::new(connection)),
        places,
        activatable,
        activator: Activator::new(places.system_bus.to_owned()),
        manager: None,
        journal,
    };
    supervised.say_left_out();
    let how = supervised.supervise(&mut service, helper.pidfd(), supervisor);
    let status = supervised.finished(how, |supervised| supervised.ended(&mut helper));
    let _ = helper.end();
    status
}

/// What a bus is served with, made: the launcher's loop, its signals'
/// sources in it, the bus's instance and options, and its broker, started
/// and told the bus.
type Prepared = (Service<Woken>, Instance, Options, Helper, PeerConnection);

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
    // Made before any thread is, so that every thread of the launcher has
    // its signals blocked and the loop's signalfds alone read them:
    // `SIGTERM` and `SIGINT` end the service, `SIGHUP` compiles the policy
    // again.
    let service = Service::new(&[Signal::TERM, Signal::INT]).map_err(Error::Loop)?;
    service
        .handle()
        .insert_source(
            Signals::new(&[Signal::HUP])
                .map_err(atomos_serving::Error::from)
                .map_err(Error::Loop)?,
            |_, woken: &mut Woken| woken.insert(Woken::HUNG_UP),
        )
        .map_err(atomos_serving::Error::from)
        .map_err(Error::Loop)?;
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
    Ok((service, instance, options, helper, connection))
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

/// `why` said as one line, with its causes: what a loop's failure is
/// carried as.
fn said<E: std::error::Error>(why: E) -> String {
    atomos_error::said(&why)
}

/// Why the launcher's loop could not watch its broker.
#[derive(Debug, thiserror::Error)]
enum Unwatched {
    /// The broker's `pidfd` could not be held again for the loop.
    #[error("the broker's pidfd could not be held for the loop")]
    Pidfd(#[source] std::io::Error),
    /// The loop would not watch the broker's end.
    #[error("the loop would not watch the broker's end")]
    Ended(#[source] atomos_event_loop::Error),
    /// The controller could not be made a source of the loop.
    #[error("the controller could not be made a source of the loop")]
    Source(#[source] atomos_dbus::waiting::Error),
    /// The loop would not watch the controller.
    #[error("the loop would not watch the controller")]
    Controller(#[source] atomos_event_loop::Error),
}

/// The launcher supervising its broker.
struct Supervised<'a> {
    launch: Launch,
    instance: Instance,
    /// The controller, shared with the loop's source that waits on it.
    connection: Rc<RefCell<PeerConnection>>,
    /// Where the machine is read and asked.
    places: Places<'a>,
    /// The names the bus may start, as last compiled.
    activatable: Activatable,
    /// The way to the system's manager.
    activator: Activator,
    /// The connection to the system's manager the loop waits on, and its
    /// source's place in the loop: the activator's, while it keeps one.
    manager: Option<(Rc<RefCell<Connection>>, RegistrationToken)>,
    journal: &'a mut dyn Journal,
}

/// How the launcher's supervision of its broker ended.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Supervision {
    /// `SIGTERM` or `SIGINT` stopped the bus.
    Stopped,
    /// The broker ended, closed its controller or could not be told: the
    /// unit starts the bus again.
    BrokerEnded,
    /// The launcher's loop failed, or could not be made, as said.
    Failed(String),
}

bitflags::bitflags! {
    /// What the launcher's sources found since its last turn.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    struct Woken: u8 {
        /// The broker ended: its pidfd is readable.
        const ENDED = 1;
        /// `SIGHUP` came.
        const HUNG_UP = 1 << 1;
        /// The broker said something, or closed the controller.
        const CONTROLLER = 1 << 2;
        /// The system's manager answered, or its connection closed.
        const MANAGER = 1 << 3;
    }
}

impl Supervised<'_> {
    /// The broker whose end `pidfd` tells supervised on `service`'s loop
    /// until it or the launcher ends, the service manager told through
    /// `supervisor`: how the supervision ended.
    fn supervise(
        &mut self,
        service: &mut Service<Woken>,
        pidfd: BorrowedFd<'_>,
        supervisor: &mut dyn Supervisor,
    ) -> Supervision {
        let handle = service.handle();
        if let Err(why) = self.watch(&handle, pidfd) {
            return Supervision::Failed(said(why));
        }
        let stop = service.stop();
        let mut woken = Woken::default();
        let mut ended = None;
        let served = service.serve(&mut woken, supervisor, |woken| {
            if let ControlFlow::Break(how) = self.turn(woken, &handle) {
                ended = Some(how);
                stop.stop();
            }
            self.longest()
        });
        match served {
            Err(why) => Supervision::Failed(said(why)),
            // `SIGTERM` or `SIGINT` -- unless the broker ended in the same
            // wait, whose end is said first.
            Ok(Ended::Signalled(_)) if ended.is_none() && !woken.contains(Woken::ENDED) => {
                Supervision::Stopped
            }
            Ok(Ended::Signalled(_) | Ended::Stopped) => ended.unwrap_or(Supervision::BrokerEnded),
        }
    }

    /// The broker's end, by its `pidfd`, and the controller, as sources of
    /// the loop of `handle`, each marking what it found for the next turn:
    /// why where one cannot be.
    fn watch(&self, handle: &LoopHandle<Woken>, pidfd: BorrowedFd<'_>) -> Result<(), Unwatched> {
        let ended = pidfd.try_clone_to_owned().map_err(Unwatched::Pidfd)?;
        handle
            .insert_source(
                Generic::<_, Infallible>::new(ended),
                |_, woken: &mut Woken| {
                    woken.insert(Woken::ENDED);
                    Ok(PostAction::Continue)
                },
            )
            .map_err(Unwatched::Ended)?;
        let controller = Source::new(Rc::clone(&self.connection)).map_err(Unwatched::Source)?;
        handle
            .insert_source(controller, |(), woken: &mut Woken| {
                woken.insert(Woken::CONTROLLER);
                PostAction::Continue
            })
            .map_err(Unwatched::Controller)?;
        Ok(())
    }

    /// What the sources found in the last wait, `woken`, handled, in the
    /// order the broker's end, `SIGHUP`, the controller and the system's
    /// manager; and the manager's connection watched by the loop of
    /// `handle` while the activator keeps one. A break, with how, where the
    /// supervision ends: the broker ended or closed its controller, or
    /// cannot be told; the loop cannot let go of a manager given up.
    fn turn(&mut self, woken: &mut Woken, handle: &LoopHandle<Woken>) -> ControlFlow<Supervision> {
        let found = std::mem::take(woken);
        if found.contains(Woken::ENDED) {
            return ControlFlow::Break(Supervision::BrokerEnded);
        }
        if found.contains(Woken::HUNG_UP) {
            self.compile_again("SIGHUP");
        }
        if found.contains(Woken::CONTROLLER) && !self.reports() {
            return ControlFlow::Break(Supervision::BrokerEnded);
        }
        // A start the reports asked for may have reached the manager, and
        // read its signals with its answers: watched before they are read.
        self.watch_manager(handle)?;
        let expired = self.activator.timeout(self.activator.now()) == Some(Duration::ZERO);
        if (found.contains(Woken::MANAGER) || expired || self.activator.pending())
            && !self.outcomes()
        {
            return ControlFlow::Break(Supervision::BrokerEnded);
        }
        self.watch_manager(handle)
    }

    /// How long the next wait may last at most: not at all where an
    /// outcome waits to be told, and no longer than the starts may wait for
    /// a manager gone from the bus ([`Activator::timeout`]).
    fn longest(&self) -> Option<Duration> {
        if self.activator.pending() {
            return Some(Duration::ZERO);
        }
        self.activator.timeout(self.activator.now())
    }

    /// The connection to the system's manager the activator keeps watched
    /// by a source of the loop of `handle` -- the source of one given up
    /// taken out first --; where none can be made, the manager is given up
    /// with its starts, which the next outcomes tell. A break where the
    /// source of one given up cannot be taken out: the loop would turn for
    /// a connection no one reads.
    fn watch_manager(&mut self, handle: &LoopHandle<Woken>) -> ControlFlow<Supervision> {
        let kept = self.activator.connection().cloned();
        if let (Some((watched, _)), Some(kept)) = (&self.manager, &kept)
            && Rc::ptr_eq(watched, kept)
        {
            return ControlFlow::Continue(());
        }
        if let Some((_, token)) = self.manager.take()
            && let Err(why) = handle.remove(token)
        {
            return ControlFlow::Break(Supervision::Failed(said(why)));
        }
        let Some(kept) = kept else {
            return ControlFlow::Continue(());
        };
        let inserted = Source::new(Rc::clone(&kept))
            .map_err(said)
            .and_then(|source| {
                handle
                    .insert_source(source, |(), woken: &mut Woken| {
                        woken.insert(Woken::MANAGER);
                        PostAction::Continue
                    })
                    .map_err(said)
            });
        match inserted {
            Ok(token) => self.manager = Some((kept, token)),
            Err(why) => self
                .activator
                .give_up(&format!("its answers cannot be waited for: {why}")),
        }
        ControlFlow::Continue(())
    }

    /// The status the launcher ends with, its supervision ended `how`:
    /// said, the broker's end told by `ended` where the broker ended.
    fn finished(&mut self, how: Supervision, ended: impl FnOnce(&mut Self) -> u8) -> u8 {
        match how {
            Supervision::Stopped => {
                self.journal.say(
                    Priority::Info,
                    &BUS_STOPPED,
                    "the bus is stopped, and its broker with it",
                );
                0
            }
            Supervision::BrokerEnded => ended(self),
            Supervision::Failed(why) => self.loop_failed(&why),
        }
    }

    /// The launcher's loop failed, for `why`, or could not be made: said,
    /// and the status the launcher ends with -- its broker ended with it,
    /// for the unit to start the bus again.
    fn loop_failed(&mut self, why: &str) -> u8 {
        self.journal.say(
            Priority::Error,
            &BUS_LOOP_FAILED,
            format_args!("the launcher's loop failed: {why}"),
        );
        BROKER_ENDED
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
            let received = self.connection.borrow_mut().receive(Duration::ZERO);
            let message = match received {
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
        let sent = told(&mut self.connection.borrow_mut(), command);
        match sent {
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
    use std::cell::RefCell;
    use std::ffi::OsString;
    use std::io::Write as _;
    use std::num::NonZeroU32;
    use std::ops::ControlFlow;
    use std::os::fd::{AsFd as _, OwnedFd};
    use std::os::unix::net::UnixStream;
    use std::rc::Rc;
    use std::time::Duration;

    use atomos_dbus::authentication::{GREETING, Guid};
    use atomos_dbus::peer_to_peer::PeerConnection;
    use atomos_event_loop::{
        EventLoop, Generic, LoopHandle, RegistrationToken, TimeoutAction, Timer,
    };
    use atomos_journal::notify::Systemd;
    use atomos_serving::Service;
    use atomos_testkit::bus::Scripted;

    use super::activation::tests::reached;
    use super::{
        Activator, BROKER_ENDED, Bus, Launch, Outcome, Places, Supervised, Supervision, Woken,
        machine_id,
    };
    use crate::broker::{Instance, Monitoring, PeerId};
    use crate::controller::{Command, Configuration, Report};
    use crate::program::PATIENCE;

    /// The GUID the tests' launchers authenticate their brokers as.
    const GUID: Guid = Guid::new([6; 16]);

    /// A launcher supervising the broker at the other end of `connection`,
    /// the controller's launcher's end, saying what it does to `journal`.
    fn supervising(journal: &mut Vec<u8>, connection: PeerConnection) -> Supervised<'_> {
        Supervised {
            launch: Launch {
                bus: Bus::Session { person: 1000 },
                monitored: false,
            },
            instance: Instance {
                guid: GUID,
                machine_id: None,
                own_uid: 1000,
                own_pid: 1,
            },
            connection: Rc::new(RefCell::new(connection)),
            places: Places {
                machine: std::path::Path::new("/nonexistent/the-test-s-machine"),
                ..Places::machine()
            },
            activatable: super::Activatable::default(),
            activator: Activator::new(Places::machine().system_bus.to_owned()),
            manager: None,
            journal,
        }
    }

    /// A launcher supervising the broker at the other end of a controller:
    /// the launcher, and the broker's end, which the test plays.
    fn supervised(journal: &mut Vec<u8>) -> (Supervised<'_>, PeerConnection) {
        let (ours, theirs) = UnixStream::pair().expect("a pair");
        // Not blocking, as the launcher makes the broker's end.
        theirs.set_nonblocking(true).expect("not blocking");
        let broker = std::thread::spawn(move || {
            PeerConnection::client(OwnedFd::from(theirs), PATIENCE).expect("authenticated")
        });
        let connection =
            PeerConnection::accept(OwnedFd::from(ours), GUID, PATIENCE).expect("accepted");
        (
            supervising(journal, connection),
            broker.join().expect("the broker's thread"),
        )
    }

    /// The launcher's end of a controller whose broker wrote `report` in
    /// the same write as the end of its authentication -- read with it, so
    /// that the socket never says it --, and the broker's raw end.
    fn holding(report: &Report) -> (PeerConnection, UnixStream) {
        let (ours, mut theirs) = UnixStream::pair().expect("a pair");
        let message = report
            .message()
            .expect("a report")
            .encode(NonZeroU32::MIN)
            .expect("written");
        let bytes = [GREETING, &message].concat();
        theirs.write_all(&bytes).expect("written");
        let connection =
            PeerConnection::accept(OwnedFd::from(ours), GUID, PATIENCE).expect("accepted");
        (connection, theirs)
    }

    /// The test's patience as a timer of the loop of `handle`: still in
    /// the loop after a dispatch without a bound -- taken out by the test
    /// -- where the dispatch did not wait it out.
    fn patience(handle: &LoopHandle<Woken>) -> RegistrationToken {
        handle
            .insert_source(Timer::from_duration(PATIENCE), |_, _| TimeoutAction::Drop)
            .expect("the patience's timer")
    }

    /// Verifies: REQ-BUS-157. Technique: fault-injection, the forced order:
    /// the broker's report read with the end of its authentication, and
    /// nothing more comes. Oracle: specification; the journal's line.
    ///
    /// The loop does not wait -- a dispatch without a bound, which a wait
    /// would end only at the patience's timer --, and the turn handles the
    /// report.
    #[test]
    fn a_report_read_with_the_authentication_is_handled_before_the_launcher_waits() {
        let mut journal = Vec::new();
        let (connection, _broker) = holding(&Report::ReloadAsked);
        let mut launcher = supervising(&mut journal, connection);
        let mut event_loop = EventLoop::<Woken>::new().expect("a loop");
        let handle = event_loop.handle();
        // The broker's process, alive: its end not readable.
        let (alive, _running) = UnixStream::pair().expect("a pair");
        launcher.watch(&handle, alive.as_fd()).expect("watched");
        let patience = patience(&handle);
        let mut woken = Woken::default();
        event_loop.dispatch(None, &mut woken).expect("a turn");
        handle
            .remove(patience)
            .expect("the report held was slept over");
        assert_eq!(woken, Woken::CONTROLLER);
        assert!(launcher.turn(&mut woken, &handle).is_continue());
        drop(launcher);
        let said = String::from_utf8_lossy(&journal);
        assert!(
            said.contains("the bus's policy was compiled again, as ReloadConfig asked"),
            "{said}"
        );
    }

    /// Verifies: REQ-BUS-158, REQ-BUS-159. Technique: state-transition --
    /// the broker's end, a stop, a loop that cannot hold the broker's end. Oracle: the
    /// supervision's end, and the journal's line.
    ///
    /// On atomos-serving's loop: the broker's end ends the supervision as
    /// the broker's; the service told it is ready and stopping; a source
    /// the loop refuses -- a regular file in place of the broker's pidfd,
    /// which epoll(7) refuses -- fails it, said.
    #[test]
    fn the_supervision_ends_with_the_broker_and_fails_where_its_loop_cannot_wait() {
        let mut journal = Vec::new();
        let (mut launcher, _broker) = supervised(&mut journal);
        // No stop signal: a test runs beside other threads.
        let mut service = Service::<Woken>::new(&[]).expect("a loop");
        let (gone, process) = UnixStream::pair().expect("a pair");
        drop(process);
        assert_eq!(
            launcher.supervise(&mut service, gone.as_fd(), &mut Systemd::default()),
            Supervision::BrokerEnded
        );
        let file = tempfile::tempfile().expect("a file");
        let mut service = Service::<Woken>::new(&[]).expect("a loop");
        let failed = launcher.supervise(&mut service, file.as_fd(), &mut Systemd::default());
        assert!(matches!(failed, Supervision::Failed(_)), "{failed:?}");
        // Each end is told and ends the launcher with its status.
        let failed = Supervision::Failed("the test's failure".to_owned());
        assert_eq!(launcher.finished(failed, |_| 0), BROKER_ENDED);
        assert_eq!(launcher.finished(Supervision::Stopped, |_| 1), 0);
        assert_eq!(
            launcher.finished(Supervision::BrokerEnded, |_| BROKER_ENDED),
            BROKER_ENDED
        );
        drop(launcher);
        let said = String::from_utf8_lossy(&journal);
        assert!(
            said.contains("the launcher's loop failed: the test's failure"),
            "{said}"
        );
        assert!(said.contains("the bus is stopped"), "{said}");
    }

    /// Verifies: REQ-BUS-159. Technique: fault-injection, a source of the
    /// loop that fails. Oracle: the supervision's end, and the journal's
    /// line.
    ///
    /// A loop whose dispatch fails ends the supervision as failed, with
    /// why: the launcher ends, and its broker with it.
    #[test]
    fn a_loop_whose_dispatch_fails_fails_the_supervision() {
        let mut journal = Vec::new();
        let (mut launcher, _broker) = supervised(&mut journal);
        let mut service = Service::<Woken>::new(&[]).expect("a loop");
        let (failing, mut writer) = UnixStream::pair().expect("a pair");
        writer.write_all(b"x").expect("written");
        service
            .handle()
            .insert_source(
                Generic::<_, std::io::Error>::new(OwnedFd::from(failing)),
                |_, _: &mut Woken| Err(std::io::Error::other("the test's source fails")),
            )
            .expect("inserted");
        // The broker's process, alive: its end not readable.
        let (alive, _running) = UnixStream::pair().expect("a pair");
        let failed = launcher.supervise(&mut service, alive.as_fd(), &mut Systemd::default());
        assert!(
            matches!(&failed, Supervision::Failed(why) if why.contains("the test's source fails")),
            "{failed:?}"
        );
    }

    /// Verifies: REQ-BUS-157, REQ-BUS-159. Technique: state-transition -- a manager
    /// reached, kept, given up under a loop that ended, reached anew under
    /// it. Oracle: the turn's end; the outcome's text.
    ///
    /// The connection to the system's manager is watched by one source
    /// while the activator keeps it; one given up whose source cannot be
    /// taken out ends the supervision as failed -- the loop would turn for
    /// a connection no one reads --; one that cannot be watched is given up
    /// with its starts.
    #[test]
    fn the_manager_s_connection_is_watched_while_it_is_kept_and_given_up_where_it_cannot_be() {
        let mut journal = Vec::new();
        let (mut launcher, _broker) = supervised(&mut journal);
        let mut event_loop = EventLoop::<Woken>::new().expect("a loop");
        let handle = event_loop.handle();
        let bus = Scripted::serve(|client| {
            reached(client);
        });
        launcher.activator = Activator::new(bus.address().to_owned());
        launcher.activator.start("org.example.A", "a@1000.service");
        assert_eq!(launcher.watch_manager(&handle), ControlFlow::Continue(()));
        assert_eq!(
            format!("{handle:?}"),
            "LoopHandle { sources: 1, .. }",
            "the manager watched"
        );
        assert_eq!(launcher.watch_manager(&handle), ControlFlow::Continue(()));
        assert_eq!(format!("{handle:?}"), "LoopHandle { sources: 1, .. }");
        // The bus closed: the manager's source marks it for the next turn.
        bus.ended();
        let mut woken = Woken::default();
        event_loop
            .dispatch(Some(PATIENCE), &mut woken)
            .expect("a turn");
        assert_eq!(woken, Woken::MANAGER);
        drop(event_loop);
        launcher.activator.give_up("the test gives it up");
        assert_eq!(
            launcher.watch_manager(&handle),
            ControlFlow::Break(Supervision::Failed("the event loop has ended".to_owned()))
        );
        let bus = Scripted::serve(|client| {
            reached(client);
        });
        launcher.activator = Activator::new(bus.address().to_owned());
        launcher.activator.start("org.example.B", "b@1000.service");
        assert_eq!(launcher.watch_manager(&handle), ControlFlow::Continue(()));
        assert!(launcher.manager.is_none());
        assert!(launcher.activator.connection().is_none(), "given up");
        assert!(matches!(
            &launcher.activator.outcomes()[..],
            [Outcome::Failed { name, failure }]
                if name == "org.example.B"
                    && failure.text
                        == "the system bus failed: its answers cannot be waited for: the event \
                            loop has ended while b@1000.service was started for org.example.B"
        ));
        bus.ended();
    }

    /// Verifies: REQ-BUS-157, REQ-BUS-158. Technique: state-transition,
    /// every mark of a wait at once. Oracle: the turn's end, the journal's lines.
    ///
    /// The broker's end ends the turn before anything else the wait found
    /// is handled -- nothing is said --; a start's outcome waiting makes
    /// the next wait take no time; and an outcome a broker gone cannot be
    /// told ends the supervision -- its unit starts the bus again (roadmap
    /// M22.37, one life; decision 0228, amended 2026-12-26).
    #[test]
    fn a_broker_gone_ends_the_turn_first_and_a_start_s_outcome_is_told_without_a_wait() {
        let mut journal = Vec::new();
        let (mut launcher, _broker) = supervised(&mut journal);
        let event_loop = EventLoop::<Woken>::new().expect("a loop");
        let handle = event_loop.handle();
        assert!(launcher.turn(&mut Woken::all(), &handle).is_break());
        drop(launcher);
        assert_eq!(String::from_utf8_lossy(&journal), "");
        let mut journal = Vec::new();
        let (mut launcher, broker) = supervised(&mut journal);
        // A start that fails at once: its outcome waits, and is told a
        // broker gone.
        launcher.activator = Activator::new(atomos_testkit::bus::CLOSED.to_owned());
        launcher.activator.start("org.example.A", "a@1000.service");
        assert_eq!(launcher.longest(), Some(Duration::ZERO));
        drop(broker);
        assert!(
            launcher.turn(&mut Woken::default(), &handle).is_break(),
            "a broker gone is taken for ended"
        );
        drop(launcher);
        let said = String::from_utf8_lossy(&journal);
        assert!(
            said.contains("the name org.example.A could not be started"),
            "{said}"
        );
        assert!(said.contains("the broker could not be told"), "{said}");
        // The broker gone, its controller marked: the turn ends with it.
        let mut journal = Vec::new();
        let (mut launcher, broker) = supervised(&mut journal);
        drop(broker);
        let mut woken = Woken::CONTROLLER;
        assert_eq!(
            launcher.turn(&mut woken, &handle),
            ControlFlow::Break(Supervision::BrokerEnded)
        );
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
