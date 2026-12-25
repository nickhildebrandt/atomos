// SPDX-License-Identifier: Apache-2.0

//! The service's run: a round at its start, and another whenever the
//! kernel announces a USB or Thunderbolt device or logind says something,
//! for as long as it runs -- an announcement of any other device makes no
//! round; one that cannot be read, or one lost, may have been the bus's
//! and makes one. Announcements make at most one round each [`SPACING`],
//! however many come. Where a person sits at the machine, logind says whether they are
//! present; where logind cannot be reached, nobody is, and it is asked for
//! again every [`AGAIN`] -- as it is while the seat's active session is
//! still opening, whose end logind tells of by no signal. The latch is kept
//! in the runtime directory, so a restart changes nothing of it; a `delay`
//! inhibitor of sleep is held so that the round that remembers what is
//! admitted at the sleep runs before the machine sleeps -- and since logind
//! waits for it then, its own program and libraries are held in memory while
//! it serves a seat, so that the round reads none of them from a disk that
//! sleeps (decision 0400).
//!
//! **It ends** where it cannot go on ([`Ended::Failed`]), where systemd asks
//! it to stop -- `SIGTERM`, read from a descriptor: the first process of a
//! PID namespace of its own is given no signal it has no handler for, and
//! the unit runs it so (CONTRIBUTING §12b) -- and where a USB controller
//! came that its confinement does not reach ([`atomos_usb_admission::confinement`]), so
//! that its unit starts it again at once around it -- marked as a device
//! that ended it is, so that controllers that come again and again cannot
//! fail it into the opening ([`crate::opening`]).

use std::ffi::OsString;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStringExt as _;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use atomos_arguments::Invocation;
use atomos_dbus::address::{self, Address};
use atomos_error::said;
use atomos_journal::entry::{Entry, FieldName};
use atomos_journal::field::Field;
use atomos_journal::message::hotplug::{
    KERNEL_RELEASE_UNKNOWN, LOGIND_LOST, LOGIND_SIGNALS_LOST, LOGIND_UNREACHABLE,
    MODULE_TABLES_UNFORMED, PRESENCE_LATCH_NOT_KEPT, PRESENCE_LATCH_UNREADABLE,
    SLEEP_DELAY_REFUSED, USB_CONTROLLER_MARK_NOT_KEPT, USB_CONTROLLER_MARK_NOT_REMOVED,
    USB_CONTROLLER_OUTGROWN, USB_CONTROLLER_REACHED, USB_OWN_FILE_UNHELD, USB_OWN_FILES_HELD,
    USB_RUNTIME_DIRECTORY_UNUSABLE, USB_SERVICE_STOP_UNHEARD,
};
use atomos_journal::{Journal, Priority};
use atomos_quantity_notation::{Memory, Notation};
use atomos_resident_interface::held::Held;
use atomos_syscall::event::{PollFd, PollFlags};
use atomos_syscall::net::netlink::uevent::Spacing;
use atomos_syscall::signal::{
    Masking, SignalSet, SignalfdFlags, pthread_sigmask, signalfd, signalfd_read,
};
use atomos_syscall::time::Timespec;
use atomos_syscall_process::Errno;
use atomos_syscall_process::process::Signal;
use atomos_usb_admission::State;
use atomos_usb_admission::bus::Bus;
use atomos_usb_admission::confinement::{Confined, Role};
use atomos_usb_admission::drivers::Families;

use crate::command_line;
use crate::kernel;
use crate::opening;
use crate::presence::Latch;
use crate::presence::logind::Logind;
use crate::service::{REFUSED, Service};

/// How long the service waits before it asks for logind again, where the
/// bus could not be reached.
pub const AGAIN: Duration = Duration::from_secs(2);

/// The least time between two rounds the kernel's announcements make due:
/// a device's burst -- the device, its interfaces, their drivers bound --
/// is one round, and a sender that floods the group makes at most four a
/// second ([`Spacing`]). What logind says is not held by it.
pub const SPACING: Duration = Duration::from_millis(250);

/// The field a [`LOGIND_SIGNALS_LOST`] entry counts the signals lost in.
pub const SIGNALS_LOST: FieldName = FieldName::new("ATOMOS_SIGNALS_LOST");

/// Where, in the runtime directory, the latch is kept.
pub const PRESENCE: &str = "presence";

/// Where the service finds what it acts on.
#[derive(Debug, Clone)]
pub struct Places {
    /// sysfs: `/sys`.
    pub sys: PathBuf,
    /// Its runtime directory, which its unit keeps until the machine stops
    /// (`RuntimeDirectoryPreserve=yes`): the marks of the devices that
    /// ended it, what came while the machine was locked, and the latch.
    pub runtime: PathBuf,
    /// The running kernel's modules, with their tables.
    pub modules: PathBuf,
    /// The system bus's address.
    pub bus: String,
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

/// Its own program and libraries held in memory (decision 0400), said in
/// `journal`: what it holds, and each file it could not hold, with why.
fn held(journal: &mut dyn Journal) -> Held {
    let (held, unheld) = Held::of_the_process();
    for why in &unheld {
        journal.say(Priority::Warning, &USB_OWN_FILE_UNHELD, said(why));
    }
    journal.say(
        Priority::Info,
        &USB_OWN_FILES_HELD,
        format_args!(
            "holds its own {} files, {}, in memory while logind waits for it",
            held.files(),
            Memory(held.bytes()).written(&Notation::ENGLISH)
        ),
    );
    held
}

/// The program run as `invocation` asks, its command line read by its tree
/// ([`command_line`]), on the machine whose root is `root` (`/` on a
/// machine): `open`, every gate opened, confined to the switches it writes
/// ([`opening::opened`]); or `serve [--seat=SEAT]`, the service
/// ([`serving`]) waiting on what `waited_on` makes -- systemd's stop and the
/// kernel's announcements ([`waited_on`] on a machine) --, systemd told it
/// is up on `notify`, the socket it named (`NOTIFY_SOCKET`). The kernel's
/// modules are found by the running kernel's release, as `released`
/// answers it (`uname(2)`'s on a machine, which no confinement hides, where
/// `ProcSubset=pid` hides `/proc/sys`). Its exit status: 1 where the run
/// could not start or go on, or the running kernel's release is not
/// answered, said, or a switch refused to open; 0 where every gate opened,
/// the run was asked to stop, or it ends to start again around a
/// controller that came ([`Ended::Outgrown`]), which its unit does at once;
/// the usage status for an invocation of neither command, which the tree
/// never gives.
pub fn started<S: Stop, A: Announcements>(
    invocation: &Invocation,
    root: &Path,
    waited_on: impl FnOnce() -> Result<(S, A), Unstarted>,
    released: impl FnOnce() -> Result<Vec<u8>, Errno>,
    notify: Option<&str>,
    journal: &mut dyn Journal,
) -> u8 {
    let sys = root.join("sys");
    let runtime = root.join(RUNTIME);
    let command = invocation.command();
    if std::ptr::eq(command, &raw const command_line::OPEN) {
        return u8::from(!opening::opened(&sys, &runtime, journal));
    }
    if !std::ptr::eq(command, &raw const command_line::SERVE) {
        return command_line::COMMAND_LINE.usage;
    }
    // A seat the tree read as text, or none.
    let seat = invocation
        .value::<String>(&command_line::SEAT)
        .ok()
        .flatten();
    // Where a person sits, logind waits for its delay lock on the way to
    // sleep: its own pages held for as long as it serves.
    let _held = seat.as_ref().map(|_| held(journal));
    let release = match release_named(released) {
        Ok(release) => release,
        Err(error) => {
            journal.say(
                Priority::Error,
                &KERNEL_RELEASE_UNKNOWN,
                format_args!(
                    "the kernel's modules and their tables cannot be found, so no driver is loaded \
                     for a device plugged in -- the release is the running kernel's own word, which \
                     nothing here can mend, a defect of the machine's to report: {}",
                    said(&error)
                ),
            );
            return 1;
        }
    };
    let places = Places {
        sys,
        runtime,
        modules: root.join(MODULES).join(release),
        bus: system_bus(root),
    };
    // Nobody to tell where systemd did not start it.
    let mut ready = || drop(atomos_journal::notify::notify(notify, "READY=1"));
    match serving(&places, seat.as_deref(), waited_on(), &mut ready, journal) {
        Ended::Stopped | Ended::Outgrown(_) => 0,
        Ended::Failed => 1,
    }
}

/// What asks the service to stop: systemd's `SIGTERM`, or a test's.
pub trait Stop: AsFd {
    /// Whether a stop was asked, read while the descriptor is readable.
    fn asked(&self) -> bool;
}

/// `SIGTERM` read from a descriptor rather than caught: blocked in the
/// calling thread -- and so in every thread it starts after -- and read from
/// a signalfd the run waits on beside the kernel's announcements.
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

/// What a run waits on as its unit starts it: `SIGTERM` read rather than
/// caught, and the kernel's announcements listened to.
///
/// # Errors
///
/// [`Unstarted`], with what the kernel refused.
pub fn waited_on() -> Result<(Terminated, kernel::Kernel), Unstarted> {
    let stop = Terminated::blocked().map_err(Unstarted::Stop)?;
    let announcements = kernel::Kernel::open().map_err(Unstarted::Announcements)?;
    Ok((stop, announcements))
}

/// The service as its unit starts it, at `places` for `seat`, waiting on
/// what [`waited_on`] made: the process confined to where it writes
/// ([`Confined`]), and the run ([`serve`]). A confinement the kernel
/// refuses is said, and the run goes on without it: the gates matter more
/// than the narrowing, and a service that ended for it would leave them to
/// `open`.
pub fn serving(
    places: &Places,
    seat: Option<&str>,
    started: Result<(impl Stop, impl Announcements), Unstarted>,
    ready: &mut dyn FnMut(),
    journal: &mut dyn Journal,
) -> Ended {
    let (stop, announcements) = match started {
        Ok(started) => started,
        Err(error @ Unstarted::Stop(_)) => {
            journal.say(Priority::Error, &USB_SERVICE_STOP_UNHEARD, said(&error));
            return Ended::Failed;
        }
        Err(error @ Unstarted::Announcements(_)) => {
            crate::journal::announcements_unheard(journal, said(&error));
            return Ended::Failed;
        }
    };
    let confined = Confined::lay(&places.sys, &places.runtime, Role::Serving);
    if let Err(error) = &confined {
        crate::journal::unconfined(journal, said(error));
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
        seat,
        &announcements,
        &stop,
        confined.as_ref().ok(),
        ready,
        journal,
    )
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
fn outgrown(places: &Places, name: String, journal: &mut dyn Journal) -> Ended {
    journal.say(
        Priority::Notice,
        &USB_CONTROLLER_OUTGROWN,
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
        journal.say(
            Priority::Error,
            &USB_CONTROLLER_MARK_NOT_KEPT,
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
fn mended(places: &Places, reached: Vec<String>, journal: &mut dyn Journal) {
    for name in reached {
        let mark = places
            .runtime
            .join(REFUSED)
            .join(format!("{OUTGROWN}{name}"));
        match std::fs::remove_file(&mark) {
            Ok(()) => journal.say(
                Priority::Info,
                &USB_CONTROLLER_REACHED,
                format_args!("the USB controller {name}, which ended the service, is reached now"),
            ),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => journal.say(
                Priority::Error,
                &USB_CONTROLLER_MARK_NOT_REMOVED,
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

/// Why the running kernel's release is not known.
#[derive(Debug, thiserror::Error)]
enum Unreleased {
    /// `uname(2)` failed.
    #[error("uname(2) did not answer the running kernel's release")]
    Unanswered(#[source] Errno),
    /// It answered what names no directory: nothing, `.`, `..`, or a word
    /// with a `/` in it.
    #[error(
        "uname(2) answered {:?} as the running kernel's release, which names no directory",
        String::from_utf8_lossy(.0)
    )]
    Unnamed(Vec<u8>),
}

/// The running kernel's release as the kernel answers `uname(2)`: what
/// [`started`] is handed on a machine, where no confinement hides it as
/// `ProcSubset=pid` hides `/proc/sys/kernel/osrelease`.
///
/// # Errors
///
/// What the kernel answered, which for a buffer of its own is nothing.
pub fn running_release() -> Result<Vec<u8>, Errno> {
    atomos_syscall::system::release()
}

/// The running kernel's release, as `released` answers it: the name of its
/// modules' directory.
fn release_named(
    released: impl FnOnce() -> Result<Vec<u8>, Errno>,
) -> Result<OsString, Unreleased> {
    let release = released().map_err(Unreleased::Unanswered)?;
    if matches!(release.as_slice(), b"" | b"." | b"..") || release.contains(&b'/') {
        return Err(Unreleased::Unnamed(release));
    }
    Ok(OsString::from_vec(release))
}

/// The system bus's address on the machine whose root is `root`: its
/// socket, [`address::SYSTEM_BUS`]'s, below the root, written as a D-Bus
/// address writes any path.
fn system_bus(root: &Path) -> String {
    let socket = address::SYSTEM_BUS.trim_start_matches("unix:path=/");
    Address::of_socket(&root.join(socket)).to_string()
}

/// The service run at `places` for the seat `seat`, where a person sits at
/// the machine, woken by `announcements`, until `stop` asks it to end; with
/// `confined`, the controllers its confinement reaches. `ready` is told once
/// the first round decided what the machine started with. It returns where
/// it cannot go on, saying why ([`Ended`]) -- never for a device, nor for a
/// failure a device or a person's process could bring about.
pub fn serve(
    places: &Places,
    seat: Option<&str>,
    announcements: &impl Announcements,
    stop: &impl Stop,
    confined: Option<&Confined>,
    ready: &mut dyn FnMut(),
    journal: &mut dyn Journal,
) -> Ended {
    let families = Families::read(&places.modules).unwrap_or_else(|error| {
        journal.say(
            Priority::Warning,
            &MODULE_TABLES_UNFORMED,
            format_args!(
                "the kernel's tables of its modules in {} are not read, so no driver counts as \
                 one of a family, and a keyboard, mouse or screen new while the person is away \
                 is held: {}",
                places.modules.display(),
                said(&error)
            ),
        );
        Families::default()
    });
    let bus = Bus::under(&places.sys);
    let service = match Service::start(bus.clone(), families, &places.runtime, journal) {
        Ok(service) => service,
        Err(error) => {
            journal.say(
                Priority::Error,
                &USB_RUNTIME_DIRECTORY_UNUSABLE,
                format_args!(
                    "its runtime directory {} cannot be used: {}",
                    places.runtime.display(),
                    said(&error)
                ),
            );
            return Ended::Failed;
        }
    };
    let presence = places.runtime.join(PRESENCE);
    let latch = Latch::kept(&presence).unwrap_or_else(|error| {
        journal.say(
            Priority::Warning,
            &PRESENCE_LATCH_UNREADABLE,
            format_args!(
                "the latch kept cannot be read, so the person's session counts as locked until \
                 its lock is shown and taken away: {}",
                said(&error)
            ),
        );
        let mut latch = Latch::default();
        latch.hear(&crate::presence::Heard::Lost);
        latch
    });
    let mut run = Run {
        service,
        latch,
        presence,
        logind: None,
        inhibitor: None,
        refused: false,
        unkept: false,
    };
    let mut due = true;
    let mut told = false;
    let mut spacing = Spacing::new(SPACING);
    loop {
        if let Some(name) = confined.and_then(|confined| confined.outgrown(&bus)) {
            return outgrown(places, name, journal);
        }
        if let (Some(seat), None) = (seat, &run.logind) {
            run.logind = connected(&places.bus, seat, journal);
            // logind reached again: what it says now is asked at once.
            due |= run.logind.is_some();
        }
        if due {
            run.round(journal);
        }
        if !told {
            ready();
            told = true;
        }
        run.hold_sleep(journal);
        // What logind sent while a call waited is read already, and no
        // wait would wake for it: a round is due at once.
        if run.logind.as_ref().is_some_and(Logind::pending) {
            due = true;
            continue;
        }
        due = match wait(
            announcements,
            stop,
            run.logind.as_ref(),
            seat.is_some(),
            &mut spacing,
        ) {
            Ok(Some(due)) => due,
            Ok(None) => return Ended::Stopped,
            Err(error) => {
                crate::journal::announcements_unheard(journal, said(&error));
                return Ended::Failed;
            }
        };
        // What logind said meanwhile -- read now, though the wait woke for
        // something else -- makes a round due as well.
        due |= run.hear(journal);
    }
}

/// What a run keeps between its rounds.
struct Run {
    service: Service,
    /// The latch, as logind's signals left it; kept in `presence`.
    latch: Latch,
    presence: PathBuf,
    logind: Option<Logind>,
    /// The `delay` inhibitor of sleep, while it is held.
    inhibitor: Option<OwnedFd>,
    /// Whether logind refused the inhibitor, said once.
    refused: bool,
    /// Whether the latch could not be kept, said once.
    unkept: bool,
}

impl Run {
    /// One round, the state asked of logind before every admission; logind
    /// failing makes nobody present, and is said.
    fn round(&mut self, journal: &mut dyn Journal) {
        let mut lost = None;
        {
            let (logind, latch) = (&mut self.logind, &mut self.latch);
            let mut now = || {
                if lost.is_some() {
                    return State::Absent;
                }
                match logind.as_mut().map(|logind| logind.present(latch)) {
                    Some(Ok(true)) => State::Present,
                    Some(Err(error)) => {
                        lost = Some(error);
                        State::Absent
                    }
                    _ => State::Absent,
                }
            };
            self.service.reconcile(&mut now, journal);
        }
        if let Some(error) = lost {
            heard_no_more(&error, journal);
            self.lose_logind();
        }
        self.keep(journal);
    }

    /// What logind sent heard; a failure, said, makes nobody present.
    /// Whether a round is due for it: anything came, or logind was lost.
    fn hear(&mut self, journal: &mut dyn Journal) -> bool {
        let due = match self
            .logind
            .as_mut()
            .map(|logind| logind.hear(&mut self.latch))
        {
            Some(Err(error)) => {
                heard_no_more(&error, journal);
                self.lose_logind();
                true
            }
            Some(Ok(came)) => came,
            None => false,
        };
        self.keep(journal);
        due
    }

    /// logind no longer heard: its connection and the inhibitor it gave let
    /// go, so a sleep waits for nobody who cannot hear it.
    fn lose_logind(&mut self) {
        self.logind = None;
        self.inhibitor = None;
    }

    /// The latch kept, and any signal of logind's lost said.
    fn keep(&mut self, journal: &mut dyn Journal) {
        let lost = self.logind.as_mut().map_or(0, Logind::take_lost);
        said_lost(lost, journal);
        match self.latch.keep(&self.presence) {
            Ok(()) => self.unkept = false,
            Err(error) if !self.unkept => {
                self.unkept = true;
                journal.say(
                    Priority::Warning,
                    &PRESENCE_LATCH_NOT_KEPT,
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

    /// The `delay` inhibitor of sleep let go once the round that runs as
    /// the machine goes to sleep is done -- whatever logind said makes a
    /// round due, and this runs after it -- and taken again once it woke.
    fn hold_sleep(&mut self, journal: &mut dyn Journal) {
        if self.latch.sleeping() {
            self.inhibitor = None;
            return;
        }
        let (Some(logind), None) = (self.logind.as_mut(), &self.inhibitor) else {
            return;
        };
        match logind.inhibit_sleep() {
            Ok(inhibitor) => {
                self.inhibitor = Some(inhibitor);
                self.refused = false;
            }
            Err(error) if !self.refused => {
                self.refused = true;
                journal.say(
                    Priority::Warning,
                    &SLEEP_DELAY_REFUSED,
                    format_args!(
                        "logind lets nothing delay the sleep, so a device that comes back as the \
                         machine wakes may not be known for what was there: {}",
                        said(&error)
                    ),
                );
            }
            Err(_) => {}
        }
    }
}

/// That `count` of logind's signals were lost, said where any was: the
/// session counts as locked until its lock is shown and taken away.
pub fn said_lost(count: u64, journal: &mut dyn Journal) {
    if count == 0 {
        return;
    }
    let text = format!(
        "{count} of logind's signals were lost to a full connection, so the person's session \
         counts as locked until its lock is shown and taken away"
    );
    journal.record(
        &Entry::new(Priority::Warning, &LOGIND_SIGNALS_LOST, &text)
            .with(&[Field::new(SIGNALS_LOST, &count)]),
    );
}

/// That logind can no longer be heard, said.
fn heard_no_more(error: &crate::presence::logind::Error, journal: &mut dyn Journal) {
    journal.say(
        Priority::Warning,
        &LOGIND_LOST,
        format_args!(
            "logind cannot be heard, so nobody counts as present until it is again: {}",
            said(error)
        ),
    );
}

/// logind on the bus at `address` for `seat`; none, said, where it cannot
/// be reached.
fn connected(address: &str, seat: &str, journal: &mut dyn Journal) -> Option<Logind> {
    Logind::connect(address, seat)
        .map_err(|error| {
            journal.say(
                Priority::Warning,
                &LOGIND_UNREACHABLE,
                format_args!(
                    "logind cannot be reached, so nobody counts as present until it is: {}",
                    said(&error)
                ),
            );
        })
        .ok()
}

/// Waits for `announcements`, `stop` or logind to say something; with a
/// seat but no logind, or logind whose seat's active session was still
/// opening ([`Logind::opening`]), for [`AGAIN`] at most. Whether a round
/// is due: a USB or Thunderbolt device announced, logind spoke, or the wait
/// for logind ran out; `None` where a stop was asked. logind's connection
/// holds nothing read and unheard here: every ask of it ends by hearing
/// what came meanwhile ([`Logind::present`]). Once announcements made a
/// round due, they are left unread for [`SPACING`] (`spacing`): what comes
/// meanwhile is one round at its end, and logind and a stop are heard
/// throughout; a wait for logind that the spacing's end cut short begins
/// again.
#[expect(
    clippy::disallowed_methods,
    reason = "a wait of its own over poll(2), standing when the row came, granted until 04-servingusers4 takes it onto the event loop, by 2027-03-26 (ci/owners.tsv, decision 0149)"
)]
fn wait(
    announcements: &impl Announcements,
    stop: &impl Stop,
    logind: Option<&Logind>,
    seated: bool,
    spacing: &mut Spacing,
) -> Result<Option<bool>, kernel::Error> {
    let again = (seated && logind.is_none_or(Logind::opening)).then_some(AGAIN);
    loop {
        let held = spacing.held(Instant::now());
        let mut watched = Vec::with_capacity(3);
        watched.push(PollFd::new(stop, PollFlags::IN));
        if let Some(logind) = logind {
            watched.push(PollFd::new(logind, PollFlags::IN));
        }
        if held.is_none() {
            watched.push(PollFd::new(announcements, PollFlags::IN));
        }
        let timeout = [again, held]
            .into_iter()
            .flatten()
            .min()
            .map(Timespec::from);
        let ready = atomos_syscall::event::poll(&mut watched, timeout.as_ref())
            .map_err(kernel::Error::Read)?;
        let stopping = watched
            .first()
            .is_some_and(|stop| !stop.revents().is_empty());
        if stopping && stop.asked() {
            return Ok(None);
        }
        if ready == 0 && held.is_some_and(|held| again.is_none_or(|again| held < again)) {
            // The spacing ended: the announcements are heard again.
            continue;
        }
        let spoke = logind.is_some()
            && watched
                .get(1)
                .is_some_and(|logind| !logind.revents().is_empty());
        drop(watched);
        let announced = held.is_none() && announcements.drained()?;
        if announced {
            spacing.kept(Instant::now());
        }
        return Ok(Some(announced || spoke || ready == 0));
    }
}

#[cfg(test)]
mod tests {
    use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
    use std::os::unix::net::UnixDatagram;
    use std::path::Path;
    use std::time::Instant;

    use atomos_syscall::net::netlink::uevent::Spacing;
    use atomos_testkit::uevent::announcement;

    use super::{SPACING, Stop, wait};
    use crate::kernel::Kernel;

    /// A stop never asked: one end of a pair whose other end says nothing.
    struct Unasked(UnixDatagram);

    impl AsFd for Unasked {
        fn as_fd(&self) -> BorrowedFd<'_> {
            self.0.as_fd()
        }
    }

    impl Stop for Unasked {
        fn asked(&self) -> bool {
            false
        }
    }

    /// Verifies: REQ-PERIPHERAL-126. Technique: scenario. Oracle: observation.
    /// A flood of announcements makes at most one round each [`SPACING`]:
    /// a USB device's makes one at once; a hundred more, of what no reader
    /// can place among them, sent just after it, make the next only once
    /// the spacing passed, and all of them that one -- the socket is left
    /// with none.
    #[test]
    fn a_flood_of_announcements_makes_at_most_one_round_each_spacing() {
        let (ours, theirs) = UnixDatagram::pair().expect("a pair");
        ours.set_nonblocking(true).expect("not waiting");
        let kernel = Kernel::over(OwnedFd::from(ours));
        let (unasked, _silent) = UnixDatagram::pair().expect("a pair");
        let stop = Unasked(unasked);
        let mut spacing = Spacing::new(SPACING);
        let usb = announcement("add", "/devices/usb1/1-2", "usb", &[]);
        theirs.send(&usb).expect("sent");
        assert_eq!(
            wait(&kernel, &stop, None, false, &mut spacing).expect("woken"),
            Some(true)
        );
        let first = Instant::now();
        for said in 0..100 {
            let flood: &[u8] = if said % 2 == 0 { &usb } else { b"add@/x\0" };
            theirs.send(flood).expect("sent");
        }
        assert_eq!(
            wait(&kernel, &stop, None, false, &mut spacing).expect("woken"),
            Some(true)
        );
        assert!(first.elapsed() >= SPACING, "{:?}", first.elapsed());
        assert!(!kernel.drained().expect("read"));
        // Seated without logind: the wait for it runs out past the
        // spacing's end, which it outlasts.
        assert!(spacing.held(Instant::now()).is_some());
        let asked = Instant::now();
        assert_eq!(
            wait(&kernel, &stop, None, true, &mut spacing).expect("ran out"),
            Some(true)
        );
        assert!(asked.elapsed() >= super::AGAIN, "{:?}", asked.elapsed());
    }

    #[test]
    fn the_system_bus_below_a_root_is_written_whatever_the_root_s_path_holds() {
        // Requirement: the system bus below any root is reached at its
        // socket. Technique: error guessing (a comma, which ends a value of
        // an address unescaped). Oracle: the D-Bus Specification's
        // escaping, `%2C`.
        assert_eq!(
            super::system_bus(Path::new("/")),
            "unix:path=/run/dbus/system_bus_socket"
        );
        assert_eq!(
            super::system_bus(Path::new("/tmp/a,root")),
            "unix:path=/tmp/a%2Croot/run/dbus/system_bus_socket"
        );
    }
}
