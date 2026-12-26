// SPDX-License-Identifier: Apache-2.0

//! The service's run: a round at its start, and another whenever the
//! kernel announces a USB or Thunderbolt device or the relay tells what
//! logind said, for as long as it runs -- an announcement of any other
//! device makes no round. Where a person sits at the machine, the relay
//! says whether they are present ([`crate::relay`], roadmap M4.176): on a
//! socket of the service's runtime directory it binds before it confines
//! itself, in a directory and with a mode that let the relay's group alone
//! reach it, each connection judged by its peer's group -- the relay's,
//! which the service runs in, and never root's user -- and each call
//! answered once the round it made due ran. While
//! no relay is connected nobody is present, and it says so: stopping the
//! relay never opens a gate (decision 0310, "The service dies" is the
//! service's own end). The latch is kept in the runtime directory, so a
//! restart changes nothing of it. The service reaches no system bus: root
//! with it in reach would be a full administrator (CONTRIBUTING §12b).
//!
//! **It ends** where it cannot go on ([`Ended::Failed`]), where systemd asks
//! it to stop -- `SIGTERM`, read from a descriptor: the first process of a
//! PID namespace of its own is given no signal it has no handler for, and
//! the unit runs it so (CONTRIBUTING §12b) -- and where a USB controller
//! came that its confinement does not reach
//! ([`atomos_hardware_admission_interface::confinement`]), so that its unit
//! starts it again at once around it -- marked as a device
//! that ended it is, so that controllers that come again and again cannot
//! fail it into the opening ([`crate::opening`]).

use std::collections::VecDeque;
use std::io::Write;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};

use atomos_error::said;
use atomos_hardware_admission_interface::bus::Bus;
use atomos_hardware_admission_interface::confinement::{Confined, Role};
use atomos_hardware_admission_interface::relay::{ACCOUNT, SOCKET};
use atomos_init::peripherals::State;
use atomos_init::peripherals::bus::Bus;
use atomos_init::peripherals::drivers::Families;
use atomos_journal::Priority;
use atomos_syscall::event::{PollFd, PollFlags};
use atomos_syscall::signal::{
    Masking, SignalSet, SignalfdFlags, pthread_sigmask, signalfd, signalfd_read,
};
use atomos_syscall_process::Errno;
use atomos_syscall_process::process::Signal;
use atomos_syscall_process::replacement::{Existing, Name, moved};
use atomos_varlink::connection::{Connection, Descriptors, Filled};
use atomos_varlink::message::{Message, Reply};
use atomos_varlink::service::Failure;

use crate::kernel;
use crate::opening;
use crate::presence::interface::{self, Called, LONGEST};
use crate::presence::{Heard, Latch, Session};
use crate::say;
use crate::service::{REFUSED, Service, Told};

/// Where, in the runtime directory, the latch is kept.
pub const PRESENCE: &str = "presence";

/// Where the service finds what it acts on.
#[derive(Debug, Clone)]
pub struct Places {
    /// sysfs: `/sys`.
    pub sys: PathBuf,
    /// Its runtime directory, which its unit keeps until the machine stops
    /// (`RuntimeDirectoryPreserve=yes`): the marks of the devices that
    /// ended it, what came while the machine was locked, the latch, and the
    /// relay's socket.
    pub runtime: PathBuf,
    /// The running kernel's modules, with their tables.
    pub modules: PathBuf,
    /// Where a person sits at the machine, how logind's presence reaches
    /// the service; none on a machine with no local session.
    pub relayed: Option<Relayed>,
}

/// How the relay reaches the service.
#[derive(Debug, Clone)]
pub struct Relayed {
    /// The seat whose presence is told.
    pub seat: String,
    /// The socket the service listens on.
    pub socket: PathBuf,
    /// The relay's group, by its ID, which a peer must be of to be the
    /// relay ([`judged`]): the group the service runs in, its unit's
    /// `Group=` ([`relay_group`]); none where the service runs in root's,
    /// and then nobody tells.
    pub group: Option<u32>,
}

/// What wakes the service: the kernel's announcements, or a test's.
pub trait Announcements: AsFd {
    /// Everything waiting read: whether a round is due.
    ///
    /// # Errors
    ///
    /// Where the source failed.
    fn drained(&self) -> Result<bool, kernel::Error>;
}

impl Announcements for kernel::Kernel {
    fn drained(&self) -> Result<bool, kernel::Error> {
        kernel::Kernel::drained(self)
    }
}

/// Where the kernel's modules are, below the root, by its release.
const MODULES: &str = "usr/lib/modules";

/// The service's runtime directory below the root, which its unit keeps
/// until the machine stops.
const RUNTIME: &str = "run/atomos-hotplug";

/// The program started with `words` on the machine whose root is `root`
/// (`/` on a machine): `open`, every gate opened, confined to the switches
/// it writes ([`opening::opened`]); `serve [--seat <seat>]`, the service
/// ([`serving`]) stopped as `stopped` makes it and woken by what
/// `announced` makes -- systemd's stop and the kernel's announcements on a
/// machine ([`stopped`], [`announced`]) --, systemd told it is up on
/// `notify`, the socket it named (`NOTIFY_SOCKET`); or `relay --seat
/// <seat>`, the relay ([`crate::relay::started`]), stopped as `stopped`
/// makes it. The kernel's modules are read by the running kernel's
/// release, from `uname(2)`: the unit's `ProcSubset=pid` hides
/// `/proc/sys`. Its exit status: 2 where the words are none of these, said
/// with its usage; 1 where the run could not start or go on, said, or a
/// switch refused to open; 0 where every gate opened, the run was asked to
/// stop, or it ends to start again around a controller that came
/// ([`Ended::Outgrown`]), which its unit does at once.
pub fn started<S: Stop, A: Announcements>(
    words: &[&str],
    root: &Path,
    stopped: impl FnOnce() -> Result<S, Unstarted>,
    announced: impl FnOnce() -> Result<A, Unstarted>,
    notify: Option<&str>,
    journal: &mut dyn Write,
) -> u8 {
    let sys = root.join("sys");
    let runtime = root.join(RUNTIME);
    let seat = match words {
        ["open"] => return u8::from(!opening::opened(&sys, &runtime, journal)),
        ["relay", "--seat", seat] => {
            return crate::relay::started(seat, root, stopped, journal);
        }
        ["sleep"] => return crate::sleep::started(root, journal),
        ["serve"] => None,
        ["serve", "--seat", seat] => Some(*seat),
        _ => {
            say(
                journal,
                Priority::Error,
                "it is run as `atomos-hotplug serve [--seat <seat>]`, `atomos-hotplug relay \
                 --seat <seat>`, `atomos-hotplug sleep` or `atomos-hotplug open`",
            );
            return 2;
        }
    };
    let announcements = match listen() {
        Ok(announcements) => announcements,
        Err(error) => {
            say(journal, Priority::Error, said(&error));
            return 1;
        }
    };
    let release =
        std::fs::read_to_string(root.join("proc/sys/kernel/osrelease")).unwrap_or_default();
    let places = Places {
        sys,
        runtime,
        modules: root
            .join(MODULES)
            .join(String::from_utf8_lossy(&release).as_ref()),
        relayed: seat.map(|seat| Relayed {
            seat: seat.to_owned(),
            socket: root.join("run").join(SOCKET),
            group: relay_group(atomos_syscall::process::getegid().as_raw(), journal),
        }),
    };
    // Nobody to tell where systemd did not start it.
    let mut ready = || drop(atomos_journal::notify::notify(notify, "READY=1"));
    let started = stopped().and_then(|stop| announced().map(|announcements| (stop, announcements)));
    match serving(&places, started, &mut ready, journal) {
        Ended::Stopped | Ended::Outgrown(_) => 0,
        Ended::Failed => 1,
    }
}

/// The relay's group, by its ID: `gid`, the group the service runs in --
/// its unit's `Group=`, the relay's account's own group (decision 0310,
/// "The unit"), which systemd names as it starts the service, so that the
/// service asks nobody for an account and starts whether or not a user
/// database answers. None, said, where it is root's, as a unit that names
/// no group runs it: then no connection is the relay's, and nobody counts
/// as present.
#[must_use]
pub fn relay_group(gid: u32, journal: &mut dyn Write) -> Option<u32> {
    if gid != 0 {
        return Some(gid);
    }
    say(
        journal,
        Priority::Error,
        format_args!(
            "the service runs in root's group, not in the relay's, {ACCOUNT}, so no relay can \
             tell logind's state and nobody counts as present"
        ),
    );
    None
}

/// Why a connection to the relay's socket is not the relay's.
#[derive(Debug, thiserror::Error)]
pub enum Stranger {
    /// The kernel could not say who connected.
    #[error(transparent)]
    Untold(atomos_peer::Refusal),
    /// Root, in whichever group: the service itself is root in the relay's
    /// group, and root may take any group it likes.
    #[error("root is never the relay, whatever its group")]
    Root,
    /// A user in another group than the relay's, or in any where the
    /// service runs in none.
    #[error(
        "the account {uid}, in the group {gid}, is not in the relay's group, {}",
        ACCOUNT
    )]
    Group {
        /// The peer's user.
        uid: u32,
        /// The peer's group.
        gid: u32,
    },
}

/// Whether the peer of a connection to the relay's socket, the user `uid`
/// in the group `gid` as the kernel named them when it connected
/// (`SO_PEERCRED`, its effective group, never a supplementary one), is the
/// relay: in the relay's group `group`, the service's own, and not root --
/// the one account whose group it is, made with it and holding nobody else
/// (CONTRIBUTING §12b), or a process of root's, which is refused.
///
/// # Errors
///
/// [`Stranger::Root`] for root, [`Stranger::Group`] for any other group.
pub fn judged(uid: u32, gid: u32, group: Option<u32>) -> Result<(), Stranger> {
    if uid == 0 {
        return Err(Stranger::Root);
    }
    if group != Some(gid) {
        return Err(Stranger::Group { uid, gid });
    }
    Ok(())
}

/// What asks the service to stop: systemd's `SIGTERM`, or a test's.
pub trait Stop: AsFd {
    /// Whether a stop was asked, read while the descriptor is readable.
    fn asked(&self) -> bool;
}

/// `SIGTERM` read from a descriptor rather than caught: blocked in the
/// calling thread -- and so in every thread it starts after -- and read from
/// a signalfd the run waits on beside what wakes it.
#[derive(Debug)]
pub struct Terminated {
    signals: OwnedFd,
}

impl Terminated {
    /// `SIGTERM` blocked in the calling thread, and read from now on.
    ///
    /// # Errors
    ///
    /// What the kernel answered, where it made no descriptor.
    pub fn blocked() -> Result<Self, Errno> {
        let set = SignalSet::empty().with(Signal::TERM)?;
        pthread_sigmask(Masking::Block, set)?;
        let signals = signalfd(set, SignalfdFlags::NONBLOCK | SignalfdFlags::CLOEXEC)?;
        Ok(Self { signals })
    }
}

impl AsFd for Terminated {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.signals.as_fd()
    }
}

impl Stop for Terminated {
    fn asked(&self) -> bool {
        signalfd_read(&self.signals) == Ok(Signal::TERM)
    }
}

/// What kept a run from being started.
#[derive(Debug, thiserror::Error)]
pub enum Unstarted {
    /// `SIGTERM` could not be blocked and read from a descriptor.
    #[error("systemd's stop could not be made readable")]
    Stop(#[source] Errno),
    /// The kernel's announcements could not be listened to, as the kernel
    /// error says.
    #[error(transparent)]
    Announcements(kernel::Error),
}

/// What a run is stopped by as its unit starts it: `SIGTERM` read rather
/// than caught.
///
/// # Errors
///
/// [`Unstarted::Stop`], with what the kernel refused.
pub fn stopped() -> Result<Terminated, Unstarted> {
    Terminated::blocked().map_err(Unstarted::Stop)
}

/// What wakes a run of the service as its unit starts it: the kernel's
/// announcements listened to.
///
/// # Errors
///
/// [`Unstarted::Announcements`], with what the kernel refused.
pub fn announced() -> Result<kernel::Kernel, Unstarted> {
    kernel::Kernel::open().map_err(Unstarted::Announcements)
}

/// The service as its unit starts it, at `places`, waiting on what
/// [`stopped`] and [`announced`] made: the relay's socket bound, where a
/// person sits at the machine ([`Listener::bound`]) -- before the process
/// is confined to where it writes ([`Confined`]), which makes no socket --
/// and the run ([`serve`]). A socket that cannot be bound, and a
/// confinement the kernel refuses, are said, and the run goes on without
/// them: the gates matter more than presence or the narrowing, and a
/// service that ended for either would leave them to `open`.
pub fn serving(
    places: &Places,
    started: Result<(impl Stop, impl Announcements), Unstarted>,
    ready: &mut dyn FnMut(),
    journal: &mut dyn Write,
) -> Ended {
    let (stop, announcements) = match started {
        Ok(started) => started,
        Err(error) => {
            say(journal, Priority::Error, said(&error));
            return Ended::Failed;
        }
    };
    let listener = places.relayed.as_ref().and_then(|relayed| {
        Listener::bound(&relayed.socket)
            .map_err(|error| {
                say(
                    journal,
                    Priority::Error,
                    format_args!(
                        "the relay's socket {} cannot be bound, so nobody counts as present: {}",
                        relayed.socket.display(),
                        said(&error)
                    ),
                );
            })
            .ok()
    });
    let confined = Confined::lay(&places.sys, &places.runtime, Role::Serving);
    if let Err(error) = &confined {
        say(
            journal,
            Priority::Error,
            format_args!(
                "it runs unconfined, its writes bounded by its unit alone: {}",
                said(error)
            ),
        );
    }
    let reached = confined.as_ref().map_or_else(
        |_| {
            Bus::under(&places.sys)
                .controllers()
                .into_iter()
                .map(|(name, _)| name)
                .collect()
        },
        |confined| confined.controllers().map(str::to_owned).collect(),
    );
    mended(places, reached, journal);
    serve(
        places,
        listener,
        &announcements,
        &stop,
        confined.as_ref().ok(),
        ready,
        journal,
    )
}

/// The socket the relay tells the service on, listened to.
#[derive(Debug)]
pub struct Listener {
    listener: UnixListener,
}

impl Listener {
    /// The socket at `socket` bound and listened to, in the group the
    /// service runs in -- the relay's -- alone: made in a directory of its
    /// own, the service's and the group's to enter and nobody else's
    /// ([`DIRECTORY_MODE`], its group set to the service's own whoever made
    /// it), and connected to by the group alone ([`SOCKET_MODE`]) -- and
    /// the service judges each peer all the same ([`judged`]). Bound under
    /// a name of its own beside it, then moved to its name in one step, over
    /// whatever was there: it is there only once it listens, and a relay
    /// that hears it made connects at once.
    ///
    /// # Errors
    ///
    /// Where the directory, its group or mode, the socket or the move was
    /// refused.
    #[expect(
        clippy::disallowed_methods,
        reason = "the relay's socket and its directory take the modes its group connects and \
                  enters by -- the group's alone, nobody else's"
    )]
    pub fn bound(socket: &Path) -> Result<Self, std::io::Error> {
        let directory = socket.parent().unwrap_or(socket);
        std::fs::create_dir_all(directory)?;
        std::os::unix::fs::chown(
            directory,
            None,
            Some(atomos_syscall::process::getegid().as_raw()),
        )?;
        std::fs::set_permissions(directory, std::fs::Permissions::from_mode(DIRECTORY_MODE))?;
        let mut binding = socket.as_os_str().to_owned();
        binding.push(".binding");
        let binding = PathBuf::from(binding);
        match std::fs::remove_file(&binding) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => return Err(error),
            _ => {}
        }
        let listener = UnixListener::bind(&binding)?;
        listener.set_nonblocking(true)?;
        std::fs::set_permissions(&binding, std::fs::Permissions::from_mode(SOCKET_MODE))?;
        moved(Name::path(&binding), Name::path(socket), Existing::Replaced)?;
        Ok(Self { listener })
    }
}

/// The mode of the relay's socket's directory: its owner's -- root's, the
/// service's -- to make the socket in, and the relay's group's to enter.
pub const DIRECTORY_MODE: u32 = 0o750;

/// The mode of the relay's socket: its owner's and the relay's group's to
/// connect to, which `connect(2)` asks as a write.
pub const SOCKET_MODE: u32 = 0o660;

impl AsFd for Listener {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.listener.as_fd()
    }
}

/// How a run ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Ended {
    /// It could not go on, said: what it waits on not made, its runtime
    /// directory unusable at the start, or its announcements no longer
    /// heard.
    Failed,
    /// A stop was asked.
    Stopped,
    /// A USB controller came that its confinement does not reach, by its
    /// root hub's name, said.
    Outgrown(String),
}

/// The run ended for the controller `name`, which came after its start
/// beyond its confinement: said, and marked as a device that ended it --
/// a dock plugged in again and again, each time a controller new to the
/// machine, fails the service for good and finds the gates kept shut.
fn outgrown(places: &Places, name: String, journal: &mut dyn Write) -> Ended {
    say(
        journal,
        Priority::Notice,
        format_args!(
            "the USB controller {name} came after the service started, beyond where it \
             may write: it starts again to reach it, and nothing below it is configured \
             until then"
        ),
    );
    let mark = places
        .runtime
        .join(REFUSED)
        .join(format!("{OUTGROWN}{name}"));
    if let Err(error) = std::fs::write(&mark, &name) {
        say(
            journal,
            Priority::Error,
            format_args!(
                "that the USB controller {name} ended the service cannot be kept, so \
                 controllers that come again and again could fail it into opening every \
                 gate: {}",
                said(&error)
            ),
        );
    }
    Ended::Outgrown(name)
}

/// The marks of the controllers `reached` that ended a run before this one,
/// removed: this run writes below them, so what they ended a start has
/// mended, and a mark left would keep every gate shut should the service
/// later fail for good for another cause ([`opening::open`]). A dock that
/// comes again and again still leaves its last controller's mark, at the
/// start systemd no longer makes. A mark that cannot be removed stays, said.
fn mended(places: &Places, reached: Vec<String>, journal: &mut dyn Write) {
    for name in reached {
        let mark = places
            .runtime
            .join(REFUSED)
            .join(format!("{OUTGROWN}{name}"));
        match std::fs::remove_file(&mark) {
            Ok(()) => say(
                journal,
                Priority::Info,
                format_args!("the USB controller {name}, which ended the service, is reached now"),
            ),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => say(
                journal,
                Priority::Error,
                format_args!(
                    "the mark of the USB controller {name}, which this run reaches, cannot be \
                     removed, so the gates stay shut should the service fail for good: {}",
                    said(&error)
                ),
            ),
        }
    }
}

/// What starts the name of the mark a controller that ended the service
/// leaves among the devices' ([`REFUSED`]), its root hub's name after it.
pub const OUTGROWN: &str = "usb-controller-";

/// The service run at `places`, woken by `announcements`, until `stop`
/// asks it to end; where a person sits at the machine, told of their
/// presence on `listener`; with `confined`, the controllers its
/// confinement reaches. `ready` is told once the first round decided what
/// the machine started with. It returns where it cannot go on, saying why
/// ([`Ended`]) -- never for a device, nor for a failure a device, a
/// person's process or the relay could bring about.
pub fn serve(
    places: &Places,
    listener: Option<Listener>,
    announcements: &impl Announcements,
    ready: &mut dyn FnMut(),
    journal: &mut dyn Write,
) {
    let families = Families::read(&places.modules).unwrap_or_else(|unformed| {
        say(
            journal,
            Priority::Warning,
            format_args!(
                "the kernel's tables of its modules in {} are not of their form, so no driver \
                 counts as one of a family, and a keyboard, mouse or screen new while the \
                 person is away is held: {}",
                places.modules.display(),
                said(&unformed)
            ),
        );
        Families::default()
    });
    let bus = Bus::under(&places.sys);
    let service = match Service::start(bus, families, &places.runtime, journal) {
        Ok(service) => service,
        Err(error) => {
            say(
                journal,
                Priority::Error,
                format_args!(
                    "its runtime directory {} cannot be used: {}",
                    places.runtime.display(),
                    said(&error)
                ),
            );
            return;
        }
    };
    let presence = places.runtime.join(PRESENCE);
    let latch = Latch::kept(&presence).unwrap_or_else(|error| {
        say(
            journal,
            Priority::Warning,
            format_args!(
                "the latch kept cannot be read, so the person's session counts as locked until \
                 its lock is shown and taken away: {}",
                said(&error)
            ),
        );
        let mut latch = Latch::default();
        latch.hear(&Heard::Lost(std::num::NonZeroU64::MIN));
        latch
    });
    let relaying = places.relayed.as_ref().map(|relayed| {
        say(
            journal,
            Priority::Info,
            "nobody counts as present until the relay tells what logind says",
        );
        Relaying {
            seat: relayed.seat.clone(),
            group: relayed.group,
            listener,
            relay: None,
            callers: Vec::new(),
            state: None,
            first: None,
            refused: 0,
        }
    });
    let mut run = Run {
        service,
        latch,
        presence,
        relaying,
        unkept: false,
    };
    let mut due = true;
    let mut told = false;
    loop {
        if let Some(name) = confined.and_then(|confined| confined.outgrown(&bus)) {
            return outgrown(places, name, journal);
        }
        if due {
            run.round(journal);
        }
        if !told {
            ready();
            told = true;
        }
        due = match wait(announcements, stop, run.relaying.as_ref()) {
            Ok(Some(due)) => due,
            Ok(None) => return Ended::Stopped,
            Err(error) => {
                say(journal, Priority::Error, said(&error));
                return;
            }
        };
        if let Some(relaying) = run.relaying.as_mut() {
            due |= relaying.accept(journal);
            due |= relaying.flush(journal);
        }
    }
}

/// What a run keeps between its rounds.
struct Run {
    service: Service,
    /// The latch, as the relay's calls left it; kept in `presence`.
    latch: Latch,
    presence: PathBuf,
    /// Where a person sits at the machine, the relay's way in.
    relaying: Option<Relaying>,
    /// Whether the latch could not be kept, said once.
    unkept: bool,
}

impl Run {
    /// One round, what the relay told heard before every admission; the
    /// relay gone makes nobody present, and is said; each of its calls
    /// read answered once the round is done. A relay found gone as it is
    /// answered makes another round.
    fn round(&mut self, journal: &mut dyn Write) {
        while self.round_once(journal) {}
    }

    /// One round; whether the relay was let go as it was answered.
    fn round_once(&mut self, journal: &mut dyn Write) -> bool {
        let mut lines = Vec::new();
        {
            let (relaying, latch) = (&mut self.relaying, &mut self.latch);
            // A machine nobody sits at is absent by its own word; one whose
            // relay told nothing yet by nobody's.
            let mut now = || match relaying.as_mut() {
                None => (State::Absent, Told::Told),
                Some(relaying) => {
                    let state = if relaying.present(latch, &mut lines) {
                        State::Present
                    } else {
                        State::Absent
                    };
                    let told = match (relaying.first.take(), &relaying.state) {
                        (Some(first), _) => Told::First(first),
                        (None, Some(_)) => Told::Told,
                        (None, None) => Told::Untold,
                    };
                    (state, told)
                }
            };
            self.service.reconcile_told(&mut now, journal);
        }
        for (priority, line) in lines {
            say(journal, priority, line);
        }
        // The latch kept before the relay is answered: an answer lets the
        // machine go to sleep.
        self.keep(journal);
        self.relaying
            .as_mut()
            .is_some_and(|relaying| relaying.answer(journal))
    }

    /// The latch kept.
    fn keep(&mut self, journal: &mut dyn Write) {
        match self.latch.keep(&self.presence) {
            Ok(()) => self.unkept = false,
            Err(error) if !self.unkept => {
                self.unkept = true;
                say(
                    journal,
                    Priority::Warning,
                    format_args!(
                        "the latch cannot be kept, so a restart of the service would forget a \
                         lock it heard: {}",
                        said(&error)
                    ),
                );
            }
            Err(_) => {}
        }
    }
}

/// The relay's way into a run: its socket, its connection, the
/// connections of its group not told on yet, and what it last told.
struct Relaying {
    /// The seat whose presence is told.
    seat: String,
    /// The relay's group; none where the service runs in root's.
    group: Option<u32>,
    /// The socket, where it could be bound.
    listener: Option<Listener>,
    /// The relay's connection: the one of its group that told last.
    relay: Option<Caller>,
    /// The group's other connections: each new one, until it tells and
    /// takes the relay's place, and the sleep's unit's, until it ends; at
    /// most [`CALLERS`].
    callers: Vec<Caller>,
    /// The state the relay last told: the seat's active session and
    /// whether the machine is going to sleep; none before its first call.
    state: Option<(Option<Session>, bool)>,
    /// The state the relay's first call after nobody's word left, until
    /// the round takes it.
    first: Option<State>,
    /// How many connections were refused, said at each doubling.
    refused: u64,
}

/// A connection of the relay's group, and the calls read on it and not
/// answered yet, in order: each answered once the round that heard it is
/// done, or refused.
struct Caller {
    connection: Connection,
    answers: VecDeque<Option<Failure>>,
}

/// How many connections of the relay's group wait at most beside the
/// relay's: a relay started again and the sleep's unit, with room to
/// spare.
pub const CALLERS: usize = 4;

/// What one connection's calls did.
struct Read {
    /// Whether it told what logind says: it is the relay's.
    told: bool,
    /// Whether it ended.
    ended: bool,
}

impl Relaying {
    /// Every connection waiting accepted: the relay's group's ([`judged`]),
    /// beside the relay's until it tells, at most [`CALLERS`]; each other
    /// refused and said at each doubling. Whether one was accepted, which
    /// makes a round due.
    fn accept(&mut self, journal: &mut dyn Write) -> bool {
        let Some(listener) = &self.listener else {
            return false;
        };
        let mut accepted = false;
        loop {
            let stream = match listener.listener.accept() {
                Ok((stream, _)) => stream,
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(error) => {
                    say(
                        journal,
                        Priority::Warning,
                        format_args!("a connection to the relay's socket failed: {error}"),
                    );
                    break;
                }
            };
            let peer = atomos_peer::User::of(&stream)
                .map_err(Stranger::Untold)
                .and_then(|user| judged(user.uid(), user.gid(), self.group));
            match peer {
                Ok(()) if self.callers.len() >= CALLERS => say(
                    journal,
                    Priority::Warning,
                    format_args!(
                        "a connection of the relay's group is let go: {CALLERS} wait already to \
                         be told"
                    ),
                ),
                Ok(()) => {
                    self.callers.push(Caller {
                        connection: Connection::new(stream, LONGEST, Descriptors::Refused),
                        answers: VecDeque::new(),
                    });
                    accepted = true;
                }
                Err(stranger) => {
                    self.refused = self.refused.saturating_add(1);
                    if self.refused.is_power_of_two() {
                        say(
                            journal,
                            Priority::Warning,
                            format_args!(
                                "a connection to the relay's socket is refused, {} so far: {}",
                                self.refused,
                                said(&stranger)
                            ),
                        );
                    }
                }
            }
        }
        accepted
    }

    /// Whether a person is present, by `latch`: every call waiting heard
    /// first -- the latch told what logind said, in order, and a sleep the
    /// sleep's unit asked for --, and nobody where no relay is connected or
    /// it told nothing yet. What is to be said is put in `lines`.
    fn present(&mut self, latch: &mut Latch, lines: &mut Vec<(Priority, String)>) -> bool {
        self.heard(latch, lines);
        self.relay.is_some()
            && self
                .state
                .as_ref()
                .is_some_and(|(session, _)| latch.present(session.as_ref()))
    }

    /// Every call that came on the relay's connection and on the others of
    /// its group, told to `latch`: the relay's first, then each other's,
    /// the first of them to tell taking the relay's place.
    fn heard(&mut self, latch: &mut Latch, lines: &mut Vec<(Priority, String)>) {
        if let Some(mut relay) = self.relay.take() {
            match self.read(&mut relay, true, latch, lines) {
                Ok(read) if !read.ended => self.relay = Some(relay),
                Ok(_) => self.lose(&Gone::Ended, lines),
                Err(why) => self.lose(&why, lines),
            }
        }
        for mut caller in std::mem::take(&mut self.callers) {
            match self.read(&mut caller, false, latch, lines) {
                Ok(Read { told: true, ended }) => {
                    lines.push((
                        Priority::Info,
                        "the relay is connected, and tells what logind says".to_owned(),
                    ));
                    self.relay = Some(caller);
                    if ended {
                        self.lose(&Gone::Ended, lines);
                    }
                }
                Ok(Read { told: false, ended }) => {
                    if !ended {
                        self.callers.push(caller);
                    }
                }
                Err(why) => lines.push((
                    Priority::Warning,
                    format!(
                        "a connection of the relay's group is let go: {}",
                        said(&why)
                    ),
                )),
            }
        }
    }

    /// Every call that came on `caller` -- the relay's where `relay` --,
    /// told to `latch`.
    fn read(
        &mut self,
        caller: &mut Caller,
        relay: bool,
        latch: &mut Latch,
        lines: &mut Vec<(Priority, String)>,
    ) -> Result<Read, Gone> {
        let mut read = Read {
            told: false,
            ended: false,
        };
        loop {
            match caller.connection.fill().map_err(Gone::Failed)? {
                Filled::Read => {}
                Filled::Waiting => break,
                Filled::Ended => {
                    read.ended = true;
                    break;
                }
            }
        }
        while let Some(received) = caller.connection.received().map_err(Gone::Failed)? {
            let Message::Call(call) = received.message else {
                return Err(Gone::Answered);
            };
            let answer = match interface::called(&call) {
                Ok(Called::Tell(told)) if told.seat == self.seat => {
                    for heard in &told.heard {
                        if let Heard::Lost(count) = heard {
                            lines.push((Priority::Warning, lost(count.get())));
                        }
                    }
                    if !read.told && !relay {
                        // Another connection takes the relay's place: what
                        // the one before told is not its word.
                        self.state = None;
                    }
                    read.told = true;
                    // The first call after nobody's word judges what came
                    // unheard by the state it begins in -- the latch as the
                    // service kept it -- and the one it ends in: present
                    // only where both are.
                    let began = self.state.is_none().then(|| {
                        let mut before = latch.clone();
                        before.present(told.session.as_ref())
                    });
                    latch.told(&told.heard, told.sleeping);
                    if let Some(began) = began {
                        let ended = latch.present(told.session.as_ref());
                        self.first = Some(if began && ended {
                            State::Present
                        } else {
                            State::Absent
                        });
                    }
                    self.state = Some((told.session, told.sleeping));
                    None
                }
                Ok(Called::Tell(_)) => Some(Failure::InvalidParameter("seat".to_owned())),
                Ok(Called::Sleep) => {
                    latch.hear(&Heard::Sleep(true));
                    lines.push((
                        Priority::Info,
                        "the machine goes to sleep: every session counts as locked until its \
                         lock is shown and taken away"
                            .to_owned(),
                    ));
                    None
                }
                Err(failure) => Some(failure),
            };
            if let Some(failure) = &answer {
                lines.push((
                    Priority::Error,
                    format!("a call on the relay's socket is refused: {failure}"),
                ));
            }
            if !call.oneway {
                caller.answers.push_back(answer);
            }
        }
        Ok(read)
    }

    /// The relay's connection let go, for `why`, said: nobody is present
    /// until it is back.
    fn lose(&mut self, why: &Gone, lines: &mut Vec<(Priority, String)>) {
        self.relay = None;
        self.state = None;
        lines.push((
            Priority::Warning,
            format!(
                "the relay is gone, so nobody counts as present until it tells what logind says \
                 again: {}",
                said(why)
            ),
        ));
    }

    /// Each call read answered, in order, on every connection; whether the
    /// relay was let go, which makes a round due.
    fn answer(&mut self, journal: &mut dyn Write) -> bool {
        for caller in self.relay.iter_mut().chain(self.callers.iter_mut()) {
            for answer in caller.answers.drain(..) {
                let reply = answer.map_or_else(
                    || Reply::new(atomos_json::Map::new()),
                    |failure| failure.reply(),
                );
                caller.connection.send(&reply.json(), Vec::new());
            }
        }
        self.flush(journal)
    }

    /// What waits to be sent sent as far as each socket takes it; more than
    /// [`LONGEST`] waiting -- a caller that reads nothing -- lets it go.
    /// Whether the relay was let go, which makes a round due.
    fn flush(&mut self, journal: &mut dyn Write) -> bool {
        self.callers
            .retain_mut(|caller| match flushed(&mut caller.connection) {
                Ok(()) => true,
                Err(why) => {
                    say(
                        journal,
                        Priority::Warning,
                        format_args!(
                            "a connection of the relay's group is let go: {}",
                            said(&why)
                        ),
                    );
                    false
                }
            });
        let Some(relay) = self.relay.as_mut() else {
            return false;
        };
        let Err(why) = flushed(&mut relay.connection) else {
            return false;
        };
        let mut lines = Vec::new();
        self.lose(&why, &mut lines);
        for (priority, line) in lines {
            say(journal, priority, line);
        }
        true
    }

    /// Every connection the run waits on: the relay's and the others.
    fn connections(&self) -> impl Iterator<Item = &Connection> {
        self.relay
            .iter()
            .chain(self.callers.iter())
            .map(|caller| &caller.connection)
    }
}

/// What waits on `connection` sent as far as its socket takes it; more
/// than [`LONGEST`] waiting is a peer that reads nothing.
fn flushed(connection: &mut Connection) -> Result<(), Gone> {
    match connection.flush() {
        Ok(_) if connection.queued() <= LONGEST => Ok(()),
        Ok(_) => Err(Gone::Unread),
        Err(error) => Err(Gone::Failed(error)),
    }
}

/// Why the relay's connection is let go.
#[derive(Debug, thiserror::Error)]
enum Gone {
    /// It could not be read or written.
    #[error("its connection failed")]
    Failed(#[source] atomos_varlink::connection::Error),
    /// It sent a reply, where it only calls.
    #[error("it answered where it only calls")]
    Answered,
    /// It ended its connection.
    #[error("it ended its connection")]
    Ended,
    /// It read none of the answers, which waited beyond their bound.
    #[error("it reads none of its answers")]
    Unread,
}

/// That `count` of logind's signals were lost, as the relay told it: the
/// session counts as locked until its lock is shown and taken away.
#[must_use]
pub fn lost(count: u64) -> String {
    format!(
        "{count} of logind's signals were lost to a full connection, so the person's session \
         counts as locked until its lock is shown and taken away"
    )
}

/// Waits for `announcements`, `stop`, or the relay's socket or connection;
/// whether a round is due: a USB or Thunderbolt device announced, or the
/// relay spoke; `None` where a stop was asked.
fn wait(
    announcements: &impl Announcements,
    stop: &impl Stop,
    relaying: Option<&Relaying>,
) -> Result<Option<bool>, kernel::Error> {
    let mut watched = vec![
        PollFd::new(announcements, PollFlags::IN),
        PollFd::new(stop, PollFlags::IN),
    ];
    let listener = relaying.and_then(|relaying| relaying.listener.as_ref());
    if let Some(listener) = listener {
        watched.push(PollFd::new(listener, PollFlags::IN));
    }
    let connections: Vec<&Connection> =
        relaying.map_or_default(|relaying| relaying.connections().collect());
    for connection in &connections {
        watched.push(PollFd::new(*connection, connection.interest()));
    }
    atomos_syscall::io::retry_on_intr(|| atomos_syscall::event::poll(&mut watched, None))
        .map_err(kernel::Error::Read)?;
    let stopping = watched
        .get(1)
        .is_some_and(|stop| !stop.revents().is_empty());
    if stopping && stop.asked() {
        return Ok(None);
    }
    let at = 2 + usize::from(listener.is_some());
    let spoke = watched.iter().skip(at).any(|connection| {
        connection
            .revents()
            .intersects(PollFlags::IN | PollFlags::HUP | PollFlags::ERROR)
    });
    let announced = announcements.drained()?;
    Ok(Some(announced || spoke))
}

#[cfg(test)]
mod tests {
    use std::os::fd::OwnedFd;
    use std::os::unix::net::{UnixListener, UnixStream};

    use super::{Listener, Relaying};

    /// Verifies: REQ-PERIPHERAL-132. Technique: fault injection -- a socket
    /// that listens on nothing, where `accept(2)` fails otherwise than for
    /// nothing waiting. Oracle: accept(2)'s `EINVAL`: the failure is said,
    /// nothing is accepted, and the run goes on.
    #[test]
    fn a_connection_the_socket_cannot_accept_is_said_and_nothing_is_accepted() {
        let (connected, _peer) = UnixStream::pair().expect("a pair");
        connected.set_nonblocking(true).expect("not waited on");
        let mut relaying = relaying(Some(Listener {
            listener: UnixListener::from(OwnedFd::from(connected)),
        }));
        let mut journal = Vec::new();
        assert!(!relaying.accept(&mut journal));
        assert!(relaying.callers.is_empty());
        assert_eq!(
            String::from_utf8(journal).expect("text"),
            format!(
                "<4>atomos-hotplug: a connection to the relay's socket failed: {}\n",
                std::io::Error::from_raw_os_error(
                    atomos_syscall_process::Errno::INVAL.raw_os_error()
                )
            )
        );
    }

    /// Verifies: REQ-PERIPHERAL-132, decision 0310 ("The unit").
    /// Technique: boundary -- a run whose socket could not be bound. Oracle:
    /// the service's description: no socket, so no connection is accepted,
    /// none makes a round due, and nothing more is said.
    #[test]
    fn a_run_without_its_socket_accepts_nothing_and_says_nothing() {
        let mut relaying = relaying(None);
        let mut journal = Vec::new();
        assert!(!relaying.accept(&mut journal));
        assert!(relaying.callers.is_empty());
        assert_eq!(String::from_utf8(journal).expect("text"), "");
    }

    /// The relaying of seat0's relay, of the group 940, on `listener`.
    fn relaying(listener: Option<Listener>) -> Relaying {
        Relaying {
            seat: "seat0".to_owned(),
            group: Some(940),
            listener,
            relay: None,
            callers: Vec::new(),
            state: None,
            first: None,
            refused: 0,
        }
    }
}
