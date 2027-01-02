// SPDX-License-Identifier: Apache-2.0

//! The service (decision 0202): the machine's knobs found once, the
//! profile the person last chose taken up, its row written before anything
//! else is served where the service acts -- the boot's power settings
//! (M5.27's processor part) --
//! and then the serving loop ([`atomos_serving`]) that waits for the
//! kernel's announcement of a power supply's change, a connection or a
//! call on its socket, the firmware's switch of its platform profile, or,
//! while a battery charges or discharges, a minute; that tells systemd's
//! watchdog it is alive; and that systemd's word to stop ends, said.
//!
//! **Its socket is systemd's** (roadmap M12.50): `atomos-power.socket`
//! listens on [`SOCKET`] from `sockets.target` on and hands it to the
//! service as its standard input; the service binds nothing. The unit
//! starts it at boot all the same -- its row is the boot's, and the empty
//! battery's guard runs whether anyone asks or not -- and a connection
//! made while it is started again waits for it in the socket's queue
//! rather than fails, so that no caller waits and tries again.
//!
//! **It stops when systemd asks** (`SIGTERM`): the signal is blocked from
//! the service's start on and read by the serving loop's own signal
//! source (signalfd(2)), and the service ends, said. It runs as the first
//! process of a PID namespace of its own, which no signal reaches that it
//! has no handler for (`pid_namespaces(7)`): without it, a stop would wait
//! for systemd's patience and its `SIGKILL`. Hung, it is killed by its
//! watchdog's `SIGKILL` for the same reason (`WatchdogSignal=`).
//!
//! **The empty battery powers the machine off** (roadmap M22.73,
//! [`crate::critical`]): on battery at 2 % or less, held 20 seconds, said
//! in the journal before, and then asked of systemd over the system bus
//! ([`crate::poweroff`]), whether anyone is signed in or not. Its state
//! says so meanwhile (`poweringOff`), for the session's warning. A bus
//! that does not answer within the call's own bound ([`Pace::answer`]) is
//! said at once at the journal's highest priority, `emerg` -- no orderly
//! power-off comes while it hangs -- and the call is made again after its
//! pause, a timer of the loop's like every other wait, for as long as the
//! battery reads empty.
//!
//! **Its time is the boot clock's**, which counts the time the machine was
//! suspended: the look and the write again are moments of it,
//! and every wait a timer of it (`CLOCK_BOOTTIME`), so that a machine that
//! wakes from a suspend reads its supplies at once where a wait ran out
//! while it slept -- a battery emptied in its sleep announces nothing when
//! the machine wakes. The empty battery's hold alone counts the time awake
//! ([`crate::critical`]), and begins again after a sleep.
//!
//! **At rest on mains, the watchdog's timer alone.** The service is the
//! machine's one guard against an empty battery, so systemd watches it
//! (`WatchdogSec=` of its unit): the loop that reads the battery tells
//! systemd `WATCHDOG=1` in the round after each half of the watchdog's
//! time, so that a hang of that loop -- a read of sysfs that never
//! returns, a manager that never answers -- is a restart. A machine on
//! mains whose settings all took is woken by nothing else but the kernel's
//! announcements and marks and its callers -- once a minute, with the
//! unit's two minutes -- and reads its supplies again only for an
//! announcement of a power supply's; while a battery charges or discharges
//! they are read again each [`Pace::look`] too, since not every battery's
//! firmware announces every percent, and once more as the fuel gauge
//! trusts the rate again after a discontinuity ([`crate::gauge`]), so that
//! the time left is said within [`Pace::distrust`] of a plug, an unplug or
//! a wake rather than a minute after. Each wakeup decides the profile, and
//! writes its row only where it differs from the row in force, each value
//! read back.
//!
//! **A machine's defaults stand until someone acts.** Where no profile was
//! kept, no program holds one and the machine runs on mains -- with a
//! battery or without one -- nothing is written, on every machine: the
//! kernel's and the firmware's defaults stay (Q-631), and the state says
//! so. A hold, or the machine running on its battery, makes the service
//! write while it lasts, and the settings it found at its start are written
//! back once it ends; a choice is kept, for the next boot too.
//!
//! **The firmware's own switch is followed.** A maker's key that switches
//! the platform profile (`sysfs_notify`, which epoll tells as a failure
//! of the file until it is read again) is the person's choice of the
//! profile it stands for, as power-profiles-daemon takes it. A setting that did not read back as written is written again,
//! after a second, then twice as long each time, up to an hour.
//!
//! What it says goes to the journal, each line with its priority: what
//! the machine offers, once; each row written, at `info`, and each value
//! the hardware did not take, at `warning`; the low battery's hold placed,
//! at `notice`, and ended, at `info`; the empty battery's hold, at `crit`,
//! and called off, at `notice`; the power-off asked, at `crit`, once a
//! hold, and asked again while the battery stays empty, each answer said
//! once for as long as it stays the same: taken, at `info`, refused, at
//! `crit`, and none from the bus, at `emerg`.

use std::convert::Infallible;
use std::fmt::Display;
use std::fs::File;
use std::io::{self, Read as _, Seek as _, SeekFrom, Write};
use std::os::fd::{AsFd as _, BorrowedFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::time::Duration;

use atomos_error::said;
use atomos_event_loop::{Generic, Interest, PostAction, Readiness};
use atomos_journal::Priority;
use atomos_journal::notify::Supervisor;
use atomos_serving::{Ended, Served, Serving};
use atomos_syscall::net::Waiting as Blocking;
use atomos_syscall::net::netlink::uevent::{self, Announcement, Heard};
use atomos_syscall::time::{
    ClockId, Itimerspec, TimerfdClockId, TimerfdFlags, TimerfdTimerFlags, Timespec,
};
use atomos_syscall_process::Errno;
use atomos_syscall_process::process::Signal;
use atomos_syscall_process::replacement::{Attributes, Existing, replace};

use crate::critical::{self, Critical, Moment};
use crate::gauge::{self, Flow, Gauge, Gauged, Reading};
use crate::interface::State;
use crate::machine::{self, Machine};
use crate::policy::{Battery, Policy, Turn};
use crate::poweroff;
use crate::profile::Profile;
use crate::row::{self, Applied, Setting};
use crate::server::{self, Server, Stream};
use crate::supply::{self, Supply};

/// The service's socket, `de.ts13.atomos.Power`, in its runtime directory.
pub const SOCKET: &str = atomos_namespace::varlink_socket!("atomos-power", "Power");

/// Where the profile the person chose is kept across restarts, in the
/// service's state directory.
pub const REMEMBERED: &str = "/var/lib/atomos-power/profile";

/// How the service paces what it does again by itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Pace {
    /// How often the supplies are read again while a battery charges or
    /// discharges.
    pub look: Duration,
    /// How long after a setting did not read back as written it is
    /// written again, the first time.
    pub retry: Duration,
    /// The longest the wait before writing again grows to, doubled each
    /// time.
    pub patience: Duration,
    /// How long an empty battery is held before the machine is powered
    /// off.
    pub hold: Duration,
    /// How long after the power-off was asked it is asked again, while the
    /// battery stays empty.
    pub again: Duration,
    /// How long the bus and systemd's manager are given to answer the
    /// power-off, its connection and its call together: its own bound.
    pub answer: Duration,
    /// How long after a discontinuity the fuel gauge trusts no rate.
    pub distrust: Duration,
}

impl Pace {
    /// A machine's pace: a minute's look while a battery charges or
    /// discharges, a write again after a second, then two, four, up to an
    /// hour; an empty battery held [`critical::HOLD`], the power-off
    /// answered within [`poweroff::ANSWER`] and asked again after
    /// [`critical::AGAIN`]; the rate distrusted [`gauge::DISTRUST`].
    pub const MACHINE: Self = Self {
        look: Duration::from_mins(1),
        retry: Duration::from_secs(1),
        patience: Duration::from_hours(1),
        hold: critical::HOLD,
        again: critical::AGAIN,
        answer: poweroff::ANSWER,
        distrust: gauge::DISTRUST,
    };
}

/// The places the service reads and writes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Places {
    /// The kernel's sysfs.
    pub sysfs: PathBuf,
    /// logind's records and the control groups, which say who is in front
    /// of the machine and may change the profile
    /// ([`crate::server::MAY_CHANGE`]).
    pub peers: atomos_peer::Roots,
    /// The profile the person chose, kept.
    pub remembered: PathBuf,
    /// The system bus, on which systemd's manager is asked to power the
    /// machine off, as a D-Bus address.
    pub manager: String,
}

impl Places {
    /// The places on a machine.
    #[must_use]
    pub fn machine() -> Self {
        Self {
            sysfs: PathBuf::from("/sys"),
            peers: atomos_peer::Roots::machine(),
            remembered: PathBuf::from(REMEMBERED),
            manager: poweroff::MANAGER.to_owned(),
        }
    }
}

/// Why the socket systemd hands the service, [`SOCKET`], cannot be served.
#[derive(Debug, thiserror::Error)]
enum Taking {
    /// The standard input it is handed as could not be taken.
    #[error("systemd's socket {SOCKET} could not be taken from the standard input")]
    Taken(#[source] io::Error),
    /// What it was handed is not the socket.
    #[error("systemd's socket {SOCKET} was not handed as the standard input")]
    Refused(#[source] crate::server::Handed),
}

/// Why the service cannot go on.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The kernel's announcements could not be listened to.
    #[error("the kernel's announcements of power supplies could not be listened to")]
    Listen(#[source] Errno),
    /// The boot clock's timer could not be made.
    #[error("a timer of the boot clock could not be made")]
    Timer(#[source] Errno),
    /// They could not be waited for.
    #[error("the kernel's announcements could not be waited for")]
    Wait(#[source] Errno),
    /// They ended.
    #[error("the kernel's announcements ended")]
    Ended,
    /// A descriptor of the service could not be duplicated for the loop.
    #[error("a descriptor of the service could not be waited for")]
    Duplicated(#[source] io::Error),
    /// The socket could not be made not to wait.
    #[error("the socket could not be made not to wait")]
    Socket(#[source] io::Error),
    /// The serving loop failed.
    #[error(transparent)]
    Loop(#[from] atomos_serving::Error),
}

/// Whether an announcement of the kernel's is of a power supply's: only
/// those make the supplies be read again.
#[must_use]
pub fn names_a_supply(announcement: &Announcement<'_>) -> bool {
    announcement.subsystem() == b"power_supply"
}

/// How the next datagram waiting on a socket of announcements is heard,
/// read into a buffer without waiting: the kernel's socket, which
/// [`Kernel::open`] listens on, by `uevent::receive`, which takes only what
/// the kernel sent; a test's play of the kernel's datagrams on a socket
/// pair by the test's own.
pub type Hear = for<'a> fn(BorrowedFd<'_>, &'a mut [u8]) -> Result<Option<Heard<'a>>, Errno>;

/// What the kernel's socket heard: `uevent::receive`, which refuses a
/// datagram of any sender but the kernel, as [`Hear`] takes it.
fn from_the_kernel<'a>(
    socket: BorrowedFd<'_>,
    buffer: &'a mut [u8],
) -> Result<Option<Heard<'a>>, Errno> {
    uevent::receive(socket, buffer)
}

/// The kernel's announcements of its devices -- a power supply plugged,
/// unplugged, charged -- on a socket of their own, and a timer of its boot
/// clock. What they say is not read: an announcement says only that the
/// supplies are to be read again, from sysfs, where the kernel says them
/// whole. One buffer, of the longest announcement, is kept for every read,
/// as PID 1 keeps its own. Both are sources of the serving loop.
#[derive(Debug)]
pub struct Kernel {
    announcements: OwnedFd,
    buffer: Vec<u8>,
    hear: Hear,
    /// What a wait for a time waits on: the boot clock counts the time
    /// suspended, which a wait's own timeout does not.
    timer: OwnedFd,
}

impl Kernel {
    /// Listening to the kernel's announcements: a netlink socket of
    /// `NETLINK_KOBJECT_UEVENT` in the kernel's group, which a process
    /// without privilege may join.
    ///
    /// # Errors
    ///
    /// [`Error::Listen`], where the kernel refuses.
    pub fn open() -> Result<Self, Error> {
        let socket = uevent::listen(Blocking::Returns).map_err(Error::Listen)?;
        Self::over(socket, from_the_kernel)
    }

    /// Announcements that come on `announcements`, which does not wait,
    /// as `hear` hears them.
    ///
    /// # Errors
    ///
    /// [`Error::Timer`], where the kernel makes no timer.
    pub fn over(announcements: OwnedFd, hear: Hear) -> Result<Self, Error> {
        let timer =
            atomos_syscall::time::timerfd_create(TimerfdClockId::Boottime, TimerfdFlags::NONBLOCK)
                .map_err(Error::Timer)?;
        Ok(Self {
            announcements,
            buffer: vec![0; uevent::LONGEST],
            hear,
            timer,
        })
    }

    /// Every announcement waiting, read and passed over; whether one was
    /// a supply's, or one was lost. The program installs no signal
    /// handler, so that no call is interrupted (`EINTR`).
    fn drained(&mut self) -> Result<bool, Error> {
        let mut any = false;
        while let Some(heard) =
            (self.hear)(self.announcements.as_fd(), &mut self.buffer).map_err(Error::Wait)?
        {
            any |= of_a_supply(&heard)?;
        }
        Ok(any)
    }

    /// The boot clock's timer set to ring once `longest` has passed:
    /// disarmed where it says no time, or nought -- a wait of nought is a
    /// look at what is ready, and a timer set to nought is disarmed.
    /// Setting it clears what it counted before.
    fn set(&self, longest: Option<Duration>) -> Result<(), Error> {
        let nought = Timespec::from(Duration::ZERO);
        atomos_syscall::time::timerfd_settime(
            &self.timer,
            TimerfdTimerFlags::empty(),
            &Itimerspec {
                it_interval: nought,
                it_value: longest.map_or(nought, Timespec::from),
            },
        )
        .map_err(Error::Wait)
    }
}

/// Whether what one read of the kernel's announcements heard may have been
/// a supply's change: an announcement of one; and what was lost to a burst
/// that ran the socket's buffer over (`ENOBUFS`, as udev's coldplug makes
/// one) or could not be read, as one of them may have been.
///
/// # Errors
///
/// [`Error::Ended`] where the socket ended.
fn of_a_supply(heard: &Heard<'_>) -> Result<bool, Error> {
    match heard {
        Heard::Announced(announcement) => Ok(names_a_supply(announcement)),
        Heard::Refused(_) | Heard::Lost => Ok(true),
        Heard::Ended => Err(Error::Ended),
    }
}

/// Says `text` to `journal` at `priority`: the one place the program writes
/// a line (§5d rule 27).
#[track_caller]
#[expect(
    clippy::disallowed_methods,
    reason = "free text of a program not yet converted to the journal's catalogue: a debt of ci/journal-unidentified.tsv (CONTRIBUTING.md §5d rule 27)"
)]
pub fn say(journal: &mut dyn atomos_journal::Journal, priority: Priority, text: impl Display) {
    // A journal that cannot be written to has nobody to tell.
    journal.record(&atomos_journal::entry::Entry::unidentified(
        priority,
        &format!("atomos-power: {text}"),
    ));
}

/// The profile kept at `file`; none where none is, or what is there names
/// none, said.
fn remembered(file: &Path, journal: &mut dyn atomos_journal::Journal) -> Option<Profile> {
    match std::fs::read_to_string(file) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
        Err(error) => {
            say(
                journal,
                Priority::Warning,
                format!(
                    "the profile chosen last could not be read from {}, and balanced is taken: {}",
                    file.display(),
                    said(&error)
                ),
            );
            None
        }
        Ok(text) => text
            .trim()
            .parse()
            .map_err(|error| {
                say(
                    journal,
                    Priority::Warning,
                    format!(
                        "{} names no profile, and balanced is taken: {}",
                        file.display(),
                        said(&error)
                    ),
                );
            })
            .ok(),
    }
}

/// `profile` kept at `file`, its content replaced whole and lasting
/// ([`atomos_syscall_process::replacement::replace`]) -- so that a power cut leaves the one
/// or the other, whole.
fn remember(file: &Path, profile: Profile) -> Result<(), io::Error> {
    replace(
        file,
        Attributes::mode(0o644),
        Existing::Replaced,
        |mut kept| kept.write_all(format!("{}\n", profile.word()).as_bytes()),
    )
}

/// The supply `sysfs` says and its batteries' gauge read, every supply
/// or part of one passed over said -- once while it stays so: `passed`
/// holds what the last reading passed over, and is replaced by this
/// reading's, so that a file that cannot be read is said again only after
/// it was read once.
fn supplied(
    sysfs: &Path,
    passed: &mut Vec<String>,
    journal: &mut dyn atomos_journal::Journal,
) -> (Supply, Reading) {
    let (sources, unread) = supply::listed(sysfs);
    let unread: Vec<String> = unread.iter().map(|unread| said(unread)).collect();
    for text in unread.iter().filter(|text| !passed.contains(text)) {
        say(journal, Priority::Warning, text);
    }
    *passed = unread;
    (Supply::of(&sources), Reading::of(&sources))
}

/// What the row in force is, and what came of it.
struct Written {
    row: Vec<Setting>,
    applied: Vec<Applied>,
}

/// The firmware's platform profile, held open: the kernel marks it when
/// the firmware switches it (`POLLPRI`), and a read through it waits anew.
struct Platform {
    file: File,
    /// What it read last.
    seen: Option<String>,
}

impl Platform {
    /// The platform profile under `sysfs`, where the machine has one.
    fn opened(sysfs: &Path, machine: &Machine) -> Option<Self> {
        machine.platform.as_ref()?;
        let mut platform = Self {
            file: File::open(sysfs.join(machine::PLATFORM_PROFILE)).ok()?,
            seen: None,
        };
        platform.changed();
        Some(platform)
    }

    /// What it reads now, where that is not what it read last.
    fn changed(&mut self) -> Option<String> {
        let mut read = String::new();
        self.file.seek(SeekFrom::Start(0)).ok()?;
        self.file.read_to_string(&mut read).ok()?;
        let read = read.trim().to_owned();
        (self.seen.as_ref() != Some(&read)).then(|| {
            self.seen = Some(read.clone());
            read
        })
    }
}

/// The machine under `places.sysfs` found and said.
fn found(places: &Places, journal: &mut dyn atomos_journal::Journal) -> Machine {
    let machine = Machine::found(&places.sysfs);
    let offered = row::offered(&machine);
    say(
        journal,
        Priority::Info,
        format!(
            "{} frequency policies ({}), {} processors with a bias, a platform profile {}; it offers {}",
            machine.policies.len(),
            machine
                .policies
                .first()
                .map_or("no driver", |policy| policy.driver.word()),
            machine.biased.len(),
            machine.platform.as_ref().map_or_else(
                || "none".to_owned(),
                |choices| format!("of {}", choices.join(", "))
            ),
            if offered.is_empty() {
                "no profile".to_owned()
            } else {
                offered
                    .iter()
                    .map(|profile| profile.word())
                    .collect::<Vec<_>>()
                    .join(", ")
            }
        ),
    );
    machine
}

/// The low battery's hold, placed or ended, said.
fn turned(turn: Turn, supply: Supply, journal: &mut dyn atomos_journal::Journal) {
    match turn {
        Turn::Placed => say(
            journal,
            Priority::Notice,
            format!("{supply}: power-saver is held until the machine is on mains"),
        ),
        Turn::Ended => say(
            journal,
            Priority::Info,
            "on mains again: the low battery's hold of power-saver ended",
        ),
        Turn::None => {}
    }
}

/// The kernel's two clocks now: the boot clock, which counts the time
/// the machine was suspended, and the monotonic clock, which counts the
/// time it was awake. A clock the kernel does not say reads as the boot's
/// first moment, which makes nothing due.
fn moment() -> Moment {
    let read = |clock| {
        atomos_syscall::time::clock_gettime(clock).map_or(Duration::ZERO, |now| {
            Duration::new(
                u64::try_from(now.tv_sec).unwrap_or(0),
                u32::try_from(now.tv_nsec).unwrap_or(0),
            )
        })
    };
    Moment {
        awake: read(ClockId::Monotonic),
        boot: read(ClockId::Boottime),
    }
}

/// `length` in seconds, as the journal says it.
fn seconds(length: Duration) -> String {
    format!("{} s", length.as_secs_f64())
}

/// What the journal is told of the empty battery's `turn`, the machine
/// read as `supply` and an empty battery held `hold`.
fn told(turn: critical::Turn, supply: Supply, hold: Duration) -> Option<(Priority, String)> {
    match turn {
        critical::Turn::Held => Some((
            Priority::Critical,
            format!(
                "{supply}: the battery is empty, and the machine is powered off in {} unless \
                 it comes on mains",
                seconds(hold)
            ),
        )),
        critical::Turn::Woke => Some((
            Priority::Critical,
            format!(
                "{supply}: awake again, the battery still empty, and the machine is powered off \
                 in {} unless it comes on mains",
                seconds(hold)
            ),
        )),
        critical::Turn::CalledOff { asked: false } => Some((
            Priority::Notice,
            format!("{supply}: the power-off is called off"),
        )),
        critical::Turn::CalledOff { asked: true } => Some((
            Priority::Notice,
            format!(
                "{supply}: the power-off is called off and asked no more; one systemd has begun \
                 goes on"
            ),
        )),
        critical::Turn::None => None,
    }
}

/// The service's state between its wakeups.
struct Service {
    places: Places,
    pace: Pace,
    machine: Machine,
    policy: Policy,
    /// The settings the machine had at the start, where balanced writes.
    own: Vec<Setting>,
    /// The row in force; none while nothing was written since the start.
    written: Option<Written>,
    /// The profile kept.
    kept: Option<Profile>,
    /// Whether a person chose since it was kept.
    chose: bool,
    /// The firmware's platform profile, followed.
    platform: Option<Platform>,
    /// When the supplies are looked at again while a battery charges or
    /// discharges, on the boot clock.
    look: Duration,
    /// How long the last wait before writing again was, and when the row
    /// is written again: while a setting does not read back as written.
    retry: Option<(Duration, Duration)>,
    /// The empty battery's action.
    critical: Critical,
    /// The manager's last answer said in this hold, so that the same one
    /// asked again is not said again.
    answered: Option<String>,
    /// How long the machine had been suspended at the last round: more
    /// since is a wake, after which the supplies are read at once.
    asleep: Duration,
    /// The batteries' fuel gauge.
    gauge: Gauge,
    /// What it said at the last reading.
    gauged: Gauged,
    /// Which way the batteries' charge flowed at the last reading.
    flow: Flow,
    /// What the last reading of the supplies passed over, as said.
    passed: Vec<String>,
}

impl Service {
    /// The service of the machine under `places`, its kept profile's row
    /// written where it acts.
    fn started(places: Places, pace: Pace, journal: &mut dyn atomos_journal::Journal) -> Self {
        let machine = found(&places, journal);
        let own = row::own(&places.sysfs, &machine);
        let platform = Platform::opened(&places.sysfs, &machine);
        let kept = remembered(&places.remembered, journal);
        let mut passed = Vec::new();
        let (supply, reading) = supplied(&places.sysfs, &mut passed, journal);
        let mut gauge = Gauge::new(pace.distrust);
        let gauged = gauge.read(&reading, moment());
        let policy = Policy::new(
            kept.unwrap_or(Profile::Balanced),
            row::offered(&machine),
            supply,
        );
        if policy.battery() == Battery::Held {
            turned(Turn::Placed, supply, journal);
        }
        let mut service = Self {
            places,
            pace,
            machine,
            policy,
            own,
            written: None,
            kept,
            chose: false,
            platform,
            look: moment().boot + pace.look,
            retry: None,
            critical: Critical::new(pace.hold, pace.again),
            answered: None,
            asleep: moment().asleep(),
            gauge,
            gauged,
            flow: reading.flow,
            passed,
        };
        service.emptied(supply, moment(), journal);
        service.enforce(journal);
        service
    }

    /// Whether the service writes the policy's rows: where a profile is
    /// kept, a program holds one, or the machine runs on its battery now.
    /// Otherwise -- on mains, nothing chosen and nothing held -- the machine
    /// keeps its kernel's and firmware's settings (Q-631), whether it has a
    /// battery or not.
    fn acting(&self) -> bool {
        self.kept.is_some() || !self.policy.holds().is_empty() || self.policy.supply().on_battery()
    }

    /// The state the interface says.
    fn state(&self) -> State {
        State::of(
            &self.policy,
            &self.machine.degraded(&self.places.sysfs),
            self.written
                .as_ref()
                .map_or(&[][..], |written| written.applied.as_slice()),
            !self.acting(),
            self.critical.powering_off(),
            &self.gauged,
        )
    }

    /// Whether a battery charges or discharges at the last reading, or the
    /// machine runs on its batteries, so that the supplies are looked at
    /// each [`Pace::look`].
    fn flowing(&self) -> bool {
        self.flow != Flow::Neither || self.policy.supply().on_battery()
    }

    /// The supplies read again, where the kernel announced a change, the
    /// look while a battery charges or discharges is due, or the gauge
    /// trusts the rate again.
    fn looked(&mut self, announced: bool, journal: &mut dyn atomos_journal::Journal) {
        let now = moment();
        let due = self.flowing() && now.boot >= self.look;
        let trusted = self
            .gauge
            .trusted()
            .is_some_and(|trusted| now.boot >= trusted);
        let woke = now.asleep() >= self.asleep.saturating_add(critical::SLEEP);
        self.asleep = now.asleep();
        if !(announced || due || trusted || woke || self.critical.due(now)) {
            return;
        }
        self.look = now.boot + self.pace.look;
        let (supply, reading) = supplied(&self.places.sysfs, &mut self.passed, journal);
        self.gauged = self.gauge.read(&reading, now);
        self.flow = reading.flow;
        let turn = self.policy.supplied(supply);
        turned(turn, supply, journal);
        self.emptied(supply, now, journal);
    }

    /// The empty battery's action at `now`, the machine read as `supply`
    /// just before: its hold begun or called off and said, and where the
    /// hold or the pause after an answer is over, the machine powered off
    /// -- said before, once a hold -- and the manager's answer said where
    /// it is another than the last.
    fn emptied(&mut self, supply: Supply, now: Moment, journal: &mut dyn atomos_journal::Journal) {
        let turn = self.critical.read(supply, now);
        if let Some((priority, text)) = told(turn, supply, self.critical.hold()) {
            self.answered = None;
            say(journal, priority, text);
        }
        if !self.critical.due(now) {
            return;
        }
        if matches!(self.critical.phase(), critical::Phase::Held { .. }) {
            say(
                journal,
                Priority::Critical,
                format!("{supply}, the battery empty: the machine is powered off now"),
            );
        }
        let (priority, answer) = match poweroff::power_off(&self.places.manager, self.pace.answer) {
            Ok(job) => (
                Priority::Info,
                format!("systemd took the power-off as {job}"),
            ),
            // The bus hangs: no orderly power-off while it does, said at
            // once at the highest priority.
            Err(error) => (
                if matches!(error, poweroff::Error::Unanswered { .. }) {
                    Priority::Emergency
                } else {
                    Priority::Critical
                },
                format!(
                    "the machine could not be powered off, and is asked again in {} while the \
                     battery stays empty: {}",
                    seconds(self.critical.again()),
                    said(&error)
                ),
            ),
        };
        self.critical.asked(moment());
        if self.answered.as_ref() != Some(&answer) {
            say(journal, priority, &answer);
            self.answered = Some(answer);
        }
    }

    /// The firmware's platform profile read again: where it was switched
    /// by other hands than the service's to a choice that stands for
    /// another profile, that profile chosen, every hold ended and told
    /// through `server`.
    fn followed(&mut self, server: &mut Server<Power>, journal: &mut dyn atomos_journal::Journal) {
        let Some(choice) = self.platform.as_mut().and_then(Platform::changed) else {
            return;
        };
        let Some(profile) = row::followed(&choice) else {
            say(
                journal,
                Priority::Info,
                format!(
                    "the firmware switched its platform profile to {choice}, which no power profile stands for"
                ),
            );
            return;
        };
        if profile == self.policy.active() {
            return;
        }
        match self.policy.choose(profile) {
            Ok(ended) => {
                server.ended(&ended);
                self.chose = true;
                say(
                    journal,
                    Priority::Info,
                    format!(
                        "the firmware switched its platform profile to {choice}: {profile} is chosen"
                    ),
                );
            }
            Err(refused) => say(
                journal,
                Priority::Info,
                format!(
                    "the firmware switched its platform profile to {choice}, and {}",
                    said(&refused)
                ),
            ),
        }
    }

    /// The profile chosen kept; the policy's row written where the service
    /// acts and the row differs from the one in force, the machine's own
    /// settings written back where it no longer acts, and either written
    /// again where a setting did not read back and the wait is over.
    fn enforce(&mut self, journal: &mut dyn atomos_journal::Journal) {
        let chosen = self.policy.chosen();
        if std::mem::take(&mut self.chose) && self.kept != Some(chosen) {
            self.kept = Some(chosen);
            if let Err(error) = remember(&self.places.remembered, chosen) {
                say(
                    journal,
                    Priority::Warning,
                    format!(
                        "the profile chosen, {chosen}, could not be kept at {}: {}",
                        self.places.remembered.display(),
                        said(&error)
                    ),
                );
            }
        }
        let supply = self.policy.supply();
        let active = self.policy.active();
        let (row, what) = if self.acting() {
            (
                row::row(&self.machine, active, supply.on_battery()),
                format!("{active} is in force, {supply}"),
            )
        } else if self.written.is_some() {
            (
                self.own.clone(),
                "on mains, nothing kept or held: the machine's own settings are back".to_owned(),
            )
        } else {
            return;
        };
        let due = self.retry.is_some_and(|(_, at)| moment().boot >= at);
        if due
            || self
                .written
                .as_ref()
                .is_none_or(|written| written.row != row)
        {
            self.write(row, &what, journal);
        }
    }

    /// `row` written and said -- written again, said only where other
    /// settings than the last time did not read back -- and the next write
    /// again set where one did not.
    fn write(&mut self, row: Vec<Setting>, what: &str, journal: &mut dyn atomos_journal::Journal) {
        let applied = row::apply(&self.places.sysfs, &row);
        // The service's own write is no switch of the firmware's.
        if let Some(platform) = &mut self.platform {
            platform.changed();
        }
        let unmet = |applied: &[Applied]| {
            applied
                .iter()
                .filter(|applied| !applied.met())
                .map(|applied| applied.setting.clone())
                .collect::<Vec<_>>()
        };
        let missed = unmet(&applied);
        let again = self.written.as_ref().filter(|written| written.row == row);
        if again.is_none_or(|written| unmet(&written.applied) != missed) {
            say(
                journal,
                Priority::Info,
                format!(
                    "{what}: {} of {} settings read back as written",
                    applied.len() - missed.len(),
                    applied.len()
                ),
            );
            for unmet in applied.iter().filter(|applied| !applied.met()) {
                say(journal, Priority::Warning, unmet);
            }
        }
        let waited = match (again, self.retry) {
            (Some(_), Some((waited, _))) => (waited * 2).min(self.pace.patience),
            _ => self.pace.retry,
        };
        self.retry = (!missed.is_empty()).then(|| (waited, moment().boot + waited));
        self.written = Some(Written { row, applied });
    }

    /// How long the next wait may last: until the look while a battery
    /// charges or discharges, the gauge's trust in the rate, the next
    /// write again or the end of an empty battery's hold or pause,
    /// whichever comes first; with every battery at rest and every setting
    /// taken, nothing.
    fn longest(&self) -> Option<Duration> {
        let now = moment();
        let look = self.flowing().then(|| self.look.saturating_sub(now.boot));
        let trusted = self
            .gauge
            .trusted()
            .map(|trusted| trusted.saturating_sub(now.boot));
        let retry = self.retry.map(|(_, at)| at.saturating_sub(now.boot));
        [look, trusted, retry, self.critical.left(now)]
            .into_iter()
            .flatten()
            .min()
    }
}

/// What the service's loop holds between its rounds: the service, its
/// connections, the kernel's announcements and timer, and what came since
/// the last round.
struct Power {
    service: Service,
    server: Server<Power>,
    kernel: Kernel,
    /// Whether the kernel announced a supply's change.
    announced: bool,
    /// What the socket said, each line with its message of the journal's
    /// catalogue.
    accepting: Vec<atomos_journal::Said>,
    /// What else came to say since the last round.
    said: Vec<(Priority, String)>,
    /// Why the service cannot go on, once something said so.
    failed: Option<Error>,
}

impl Power {
    /// One round between two waits: the supplies read where they are due,
    /// the firmware's switch followed, every call that came answered, the
    /// policy's row written where it changed, the new state sent to the
    /// subscribers, every line said, and what is queued sent and the
    /// loop's sources of the connections set as they now are; how long
    /// the next wait may last -- nought where a call waits whole already,
    /// or a hold ended, and else until a source is ready, the boot clock's
    /// timer set for the look while a battery charges or discharges, the
    /// gauge's trust in the rate again, the next write again or the end
    /// of the empty battery's hold or pause.
    fn round(&mut self, journal: &mut dyn atomos_journal::Journal) -> Option<Duration> {
        let Self {
            service, server, ..
        } = self;
        service.looked(std::mem::take(&mut self.announced), journal);
        service.followed(server, journal);
        let state = service.state();
        // What changed since the last round without a cause of its own --
        // a lap, the heat -- is sent before a new subscriber is told it.
        server.publish(&state);
        service.chose |= server
            .serve(&mut service.policy, &state, &service.places.peers)
            .chose;
        service.enforce(journal);
        server.publish(&service.state());
        for (priority, message, line) in self.accepting.drain(..) {
            journal.say(priority, message, line);
        }
        for (priority, note) in self.said.drain(..).chain(server.notes()) {
            say(journal, priority, note);
        }
        // A hold whose connection failed as its replies were sent ends,
        // and the next round decides again at once.
        let flushed = server.flush(&mut service.policy);
        let released = flushed.as_ref().is_ok_and(|released| *released);
        let longest = if released || server.ready() {
            Some(Duration::ZERO)
        } else {
            service.longest()
        };
        let set = self.kernel.set(longest);
        let refused = flushed.map_err(atomos_serving::Error::from);
        self.failed = (self.failed.take())
            .or(refused.err().map(Error::Loop))
            .or(set.err());
        longest.filter(Duration::is_zero)
    }
}

/// The service run until it cannot go on or one of `stop_on` comes --
/// `SIGTERM`, systemd's word to stop --: the signals blocked first, the
/// machine under `places.sysfs` read, its kept profile's row written where
/// it acts, `socket` -- what systemd handed it, [`SOCKET`] -- taken, and
/// `supervisor` told it is ready; every wakeup the loop brings served, and
/// `supervisor` told it is alive at each half of its watchdog's time,
/// where it watches, and that it stops. The exit status: 0 where a stop
/// signal ended it, said; 1 where the kernel's announcements could not be
/// listened to or fail, `socket` is no listening Unix stream socket or the
/// loop fails -- the boot's row written all the same.
pub fn serve(
    places: &Places,
    socket: Result<OwnedFd, io::Error>,
    supervisor: &mut dyn Supervisor,
    kernel: Result<Kernel, Error>,
    journal: &mut dyn atomos_journal::Journal,
    pace: Pace,
    stop_on: &[Signal],
) -> u8 {
    // The stop signals blocked first, while the program runs its one
    // thread: one that comes while the machine is read waits for the loop.
    let serving = atomos_serving::Service::new(stop_on);
    // The boot's row first: a machine whose service cannot go on keeps it.
    let service = Service::started(places.clone(), pace, journal);
    let kernel = match kernel {
        Ok(kernel) => kernel,
        Err(error) => {
            say(journal, Priority::Error, said(&error));
            return 1;
        }
    };
    let handed = socket
        .map_err(Taking::Taken)
        .and_then(|socket| server::handed(socket).map_err(Taking::Refused));
    let listener = match handed {
        Ok(listener) => listener,
        Err(error) => {
            say(journal, Priority::Error, said(&error));
            return 1;
        }
    };
    let serving = match serving {
        Ok(serving) => serving,
        Err(error) => {
            say(journal, Priority::Error, said(&Error::Loop(error)));
            return 1;
        }
    };
    let mut power = Power {
        service,
        server: Server::new(serving.handle()),
        kernel,
        announced: false,
        accepting: Vec::new(),
        said: Vec::new(),
        failed: None,
    };
    match served(&mut power, serving, listener, supervisor, journal) {
        Ok(signal) => {
            say(
                journal,
                Priority::Notice,
                format!("stopping, as {signal} asked"),
            );
            0
        }
        Err(error) => {
            say(journal, Priority::Error, said(&error));
            1
        }
    }
}

/// The form the socket's connections are held on, in the loop's data.
fn form(power: &mut Power) -> &mut atomos_varlink::server::Server<Power, Stream> {
    power.server.form()
}

/// A source that only wakes the loop: the round after it reads what it
/// stands for.
#[expect(
    clippy::unnecessary_wraps,
    reason = "a source's callback answers what the loop does with it"
)]
fn woken(_: Readiness, _: &mut Power) -> Result<PostAction, Infallible> {
    Ok(PostAction::Continue)
}

/// `power` served on `serving`, its loop, its socket `listener`'s
/// connections accepted, until one of the loop's stop signals comes --
/// which one -- or it cannot go on.
fn served(
    power: &mut Power,
    mut serving: atomos_serving::Service<Power>,
    listener: std::os::unix::net::UnixListener,
    supervisor: &mut dyn Supervisor,
    journal: &mut dyn atomos_journal::Journal,
) -> Result<Signal, Error> {
    let handle = serving.handle();
    let socket = Serving::new(listener, SOCKET, server::caps())
        .map_err(Error::Socket)?
        .reserved_for(server::reserving(power.service.places.peers.clone()));
    handle
        .insert_source(socket, |served, power: &mut Power| match served {
            Served::Connection(connection) => power.server.admit(connection, form),
            Served::Said(said) => power.accepting.push(said),
        })
        .map_err(atomos_serving::Error::from)?;
    let announcements = power.kernel.announcements.try_clone();
    handle
        .insert_source(
            Generic::new(announcements.map_err(Error::Duplicated)?),
            |_, power: &mut Power| {
                let drained = power.kernel.drained();
                power.announced |= drained.as_ref().is_ok_and(|any| *any);
                power.failed = power.failed.take().or(drained.err());
                Ok::<_, Infallible>(PostAction::Continue)
            },
        )
        .map_err(atomos_serving::Error::from)?;
    // The timer is set anew by every round, which clears what it counted.
    let timer = power.kernel.timer.try_clone().map_err(Error::Duplicated)?;
    handle
        .insert_source(Generic::new(timer), woken)
        .map_err(atomos_serving::Error::from)?;
    // The platform profile's switch is told as the file's failure, until a
    // round reads it again. A file that cannot be waited for -- one of no
    // kernel's attribute -- is read at each round alone.
    if let Some(platform) = &power.service.platform {
        let file = platform.file.try_clone().map_err(Error::Duplicated)?;
        let switched = Generic::with_interest(file, Interest::HANG_UP);
        let watched = handle.insert_source(switched, woken);
        power.said.extend(watched.err().map(|error| {
            (
                Priority::Warning,
                format!(
                    "the firmware's platform profile cannot be waited for, and is read at each \
                     wakeup alone: {}",
                    said(&error)
                ),
            )
        }));
    }
    let stop = serving.stop();
    let ended = serving.serve(power, supervisor, |power| {
        let wait = (power.failed.is_none())
            .then(|| power.round(journal))
            .flatten();
        if power.failed.is_some() {
            stop.stop();
        }
        wait
    })?;
    match ended {
        Ended::Signalled(signal) => Ok(signal),
        Ended::Stopped => Err(power.failed.take().unwrap_or(Error::Ended)),
    }
}

#[cfg(test)]
mod tests {
    use std::os::fd::{AsFd as _, OwnedFd};
    use std::os::unix::net::UnixDatagram;

    use atomos_journal::Priority;
    use atomos_syscall::net::netlink::uevent::{self, Announcement, Heard, Refusal};

    use super::{Error, Kernel, of_a_supply, told};
    use crate::critical::{HOLD, Turn};
    use crate::supply::{Battery, Supply};

    #[test]
    fn one_buffer_of_the_longest_announcement_is_kept_for_every_read() {
        let (sent, heard) = UnixDatagram::pair().expect("a pair of datagram sockets");
        heard.set_nonblocking(true).expect("reads that do not wait");
        let mut kernel = Kernel::over(OwnedFd::from(heard), atomos_testkit::udev::played)
            .expect("a timer of the boot clock");
        let kept = (kernel.buffer.as_ptr(), uevent::LONGEST);
        let supply = b"change@/devices/LNXSYSTM:00/AC\0ACTION=change\0\
                       DEVPATH=/devices/LNXSYSTM:00/AC\0SUBSYSTEM=power_supply\0SEQNUM=4211\0";
        for _ in 0..2 {
            sent.send(supply).expect("an announcement sent");
            assert!(matches!(kernel.drained(), Ok(true)));
            assert_eq!((kernel.buffer.as_ptr(), kernel.buffer.len()), kept);
        }
    }

    /// Technique: partition (nothing waiting, a supply's announcement a
    /// process sent). Oracle: specification -- netlink(7): the kernel
    /// sends its announcements from port nought, and a socket of another
    /// family says no netlink sender, so what the product's hearing takes
    /// there is nothing or refused, never a supply's change.
    ///
    /// Verifies: REQ-NETLINK-13
    #[test]
    fn the_kernel_s_hearing_takes_nothing_a_process_sent() {
        let (sent, heard) = UnixDatagram::pair().expect("a pair of datagram sockets");
        let mut buffer = [0_u8; uevent::LONGEST];
        assert!(matches!(
            super::from_the_kernel(heard.as_fd(), &mut buffer),
            Ok(None)
        ));
        let supply = b"change@/devices/LNXSYSTM:00/AC\0ACTION=change\0\
                       DEVPATH=/devices/LNXSYSTM:00/AC\0SUBSYSTEM=power_supply\0SEQNUM=4211\0";
        sent.send(supply).expect("an announcement sent");
        assert!(matches!(
            super::from_the_kernel(heard.as_fd(), &mut buffer),
            Ok(Some(Heard::Refused(Refusal::Unsent)))
        ));
    }

    #[test]
    fn a_lost_or_unread_announcement_makes_the_supplies_be_read_and_an_end_ends() {
        let net =
            b"add@/devices/virtual/net/veth0\0ACTION=add\0DEVPATH=/devices/virtual/net/veth0\0\
                    SUBSYSTEM=net\0SEQNUM=4212\0";
        let net = Announcement::read(net).expect("an announcement in the kernel's form");
        assert!(matches!(of_a_supply(&Heard::Announced(net)), Ok(false)));
        assert!(matches!(of_a_supply(&Heard::Lost), Ok(true)));
        assert!(matches!(
            of_a_supply(&Heard::Refused(Refusal::Header)),
            Ok(true)
        ));
        assert!(matches!(of_a_supply(&Heard::Ended), Err(Error::Ended)));
    }

    #[test]
    fn a_wake_during_the_hold_is_said_as_the_hold_begun_again() {
        let empty = Supply {
            mains: false,
            outside: false,
            battery: Some(Battery {
                percent: Some(1),
                charging: false,
            }),
        };
        assert_eq!(
            told(Turn::Woke, empty, HOLD),
            Some((
                Priority::Critical,
                "on battery, the battery at 1 %: awake again, the battery still empty, and the \
                 machine is powered off in 20 s unless it comes on mains"
                    .to_owned()
            ))
        );
        assert_eq!(told(Turn::None, empty, HOLD), None);
    }
}
