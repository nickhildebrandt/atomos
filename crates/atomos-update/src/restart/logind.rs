// SPDX-License-Identifier: Apache-2.0

//! The restart's run against logind on the system bus (M9.63): what it
//! reads, what it waits for, and the moment it ends at. It asks logind for
//! nothing and systemd's manager for nothing: the run ends at the moment
//! [`decided`] restarts the machine, and systemd starts the machine again as
//! the unit succeeds (`SuccessAction=reboot`).
//!
//! - **A person's session there** is a session of logind's of the class
//!   `user` (`ListSessions`, each session's `Class`): a greeter's or a
//!   background session is nobody.
//! - **An inhibitor held** is `shutdown` among the manager's
//!   `BlockInhibited`: a block inhibitor on shutdown, whoever holds it --
//!   the session manager's for an unsaved document or work that writes
//!   (decision 0209). Before the deadline the run waits while one is held;
//!   systemd's restart is gated by none of logind's, so the run is what
//!   honours them.
//! - **It waits** on the bus and on a timer of the wall clock at once
//!   ([`Logind::wait`]): every change logind announces -- a session new or
//!   gone, the inhibitors changed -- the moment the decision named, and the
//!   wall clock set (`TFD_TIMER_CANCEL_ON_SET`), each wakes it to decide
//!   again. No question is asked again on a schedule. A change of the
//!   reasons' directory (inotify(7)) -- a later push's writer taking them
//!   away as it begins to overwrite the version, or leaving one -- ends it,
//!   to be decided anew by the version then written ([`Ran::Reasons`]), by
//!   what the runs keep ([`Kept`]): the deadline of the oldest version not
//!   yet run, which a later version never moves later, and the warning
//!   said, which a later version does not say anew -- so that a stream of
//!   pushes never puts the restart off past the first deadline and one
//!   warning (decision 0067, amended 2026-12-26).
//! - **The warning's quarter of an hour is the machine's time awake**
//!   (`CLOCK_MONOTONIC`, [`Seat::awake`]), never the wall clock's: the
//!   deadline and the windows are moments of the wall clock, and a clock
//!   set forward brings them nearer, but a person warned has fifteen
//!   minutes in front of the machine whatever the clock is set to -- and
//!   the time it slept is no time in front of it.
//!
//! [`run`] is the loop, over a [`Seat`]: logind on a machine's bus
//! ([`Logind`]), a stand-in in the tests. A seat that fails ends the run in
//! its failure -- the bus restarted under the connection, logind not there
//! as it is asked, an answer late on a loaded machine -- and systemd starts
//! the run again (the unit's `Restart=`), so that no version is left unrun
//! and the program keeps no pause of its own; the run started again warns
//! anew. A logind restarted between two questions fails nothing: what it
//! announced while it was away is lost, and it is read anew at the run's
//! next moment -- an inhibitor let go meanwhile honoured until then, the
//! restart later, never sooner.

use std::fs::File;
use std::io::Read as _;
use std::os::fd::AsFd as _;
use std::time::Duration;

use atomos_dbus::connection::{Connection, PROPERTIES};
use atomos_dbus::matching::MatchRule;
use atomos_dbus::message::{Kind, Message};
use atomos_dbus::value::Value;
use atomos_journal::Priority;
use atomos_syscall::event::epoll::{self, Event, EventFlags, Events};
use atomos_syscall::time::{
    ClockId, Itimerspec, TimerfdClockId, TimerfdFlags, TimerfdTimerFlags, Timespec, clock_gettime,
    timerfd_create, timerfd_settime,
};
use jiff::{SignedDuration, Timestamp};

use super::{Decision, Facts, Inhibitors, Policy, Unlock, decided};
use crate::deadline::Deadline;

/// logind's name on the system bus.
pub const LOGIND: &str = "org.freedesktop.login1";

/// logind's manager.
pub const MANAGER_PATH: &str = "/org/freedesktop/login1";

/// The manager's interface.
pub const MANAGER: &str = "org.freedesktop.login1.Manager";

/// A session's interface.
pub const SESSION: &str = "org.freedesktop.login1.Session";

/// How long logind is given to answer a question.
const ANSWER: Duration = Duration::from_secs(25);

/// Why a seat failed the restart's run.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The bus, or logind on it.
    #[error("logind could not be asked")]
    Bus(#[from] atomos_dbus::connection::Error),
    /// A message that could not be made.
    #[error("a message to logind could not be made")]
    Message(#[from] atomos_dbus::message::Error),
    /// A match rule that could not be made.
    #[error("a match rule for logind could not be made")]
    Rule(#[from] atomos_dbus::matching::Error),
    /// The timer, or the wait.
    #[error("the restart's wait failed")]
    Wait(#[from] atomos_syscall_process::Errno),
    /// An answer of logind's of no shape it gives.
    #[error("logind's answer to {0} is of no shape it gives")]
    Answer(&'static str),
}

/// What the restart asks and waits on.
pub trait Seat {
    /// The moment it is now.
    fn now(&self) -> Timestamp;
    /// How long the machine has been awake: a clock never set and still
    /// while the machine sleeps, which the warning's quarter of an hour is
    /// counted on.
    ///
    /// # Errors
    ///
    /// [`Error`] where it could not be read.
    fn awake(&self) -> Result<Duration, Error>;
    /// Whether a person's session is there.
    ///
    /// # Errors
    ///
    /// [`Error`] where it could not be asked.
    fn person(&mut self) -> Result<bool, Error>;
    /// Whether a block inhibitor on shutdown is held.
    ///
    /// # Errors
    ///
    /// [`Error`] where it could not be asked.
    fn inhibited(&mut self) -> Result<bool, Error>;
    /// Wait until `until`, or a change, or the wall clock set: what it
    /// woke at.
    ///
    /// # Errors
    ///
    /// [`Error`] where it could not wait.
    fn wait(&mut self, until: Option<Timestamp>) -> Result<Woken, Error>;
}

/// What a [`Seat::wait`] woke at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Woken {
    /// The moment waited for, a change of logind's, or the wall clock set:
    /// decided again.
    Decide,
    /// The reasons to start the machine again changed -- a later run of the
    /// updater took them away as it began, or left one: what the run
    /// decides by is read anew.
    Reasons,
}

/// How the restart's run ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ran {
    /// At the moment it restarts the machine: how it stands to logind's
    /// inhibitors.
    Restarts(Inhibitors),
    /// The reasons changed while it waited ([`Woken::Reasons`]): what it
    /// decides by is read anew.
    Reasons,
}

/// What the machine restarts by: its policy, the zone of its windows, how
/// it opens its vault, and the deadline of the version written.
#[derive(Debug, Clone)]
pub struct Restarting {
    /// How it restarts.
    pub policy: Policy,
    /// The zone its windows are in.
    pub zone: jiff::tz::TimeZone,
    /// How it opens its vault.
    pub unlock: Unlock,
    /// The version's deadline.
    pub deadline: Deadline,
}

/// What the restart's runs carry over a change of the reasons, from the
/// version first written on to each written over it until the machine
/// restarts (decision 0067, amended 2026-12-26): so that a stream of pushes
/// never puts a restart off -- it comes no later than the first deadline
/// and one warning.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Kept {
    /// The deadline of the oldest version written and not yet run, as each
    /// version written over it kept it ([`Deadline::kept_over`]).
    deadline: Option<Deadline>,
    /// When the person was warned, by the time the machine was awake
    /// ([`Seat::awake`]): a version written over the one warned of restarts
    /// by that warning, and warns nobody anew.
    warned: Option<Duration>,
}

impl Kept {
    /// The deadline the run waits by, `written` the deadline of the version
    /// written now: the one kept over it, where an earlier version's is.
    #[must_use]
    pub fn deadline(&self, written: Deadline) -> Deadline {
        self.deadline
            .map_or(written, |kept| kept.kept_over(written))
    }
}

/// The restart's run over `seat`: decided at each moment and change until
/// the machine restarts, each warning said, and ended there -- how the
/// restart stands to logind's inhibitors, said -- or until the reasons to
/// start the machine again changed, as a later run of the updater wrote
/// another version or began to. What it waited by is kept in `kept` for the
/// run of the version written next: the deadline the oldest version not yet
/// run keeps, and the warning said.
///
/// # Errors
///
/// [`Error`] where the seat fails the run -- the bus restarted, logind not
/// there as it is asked, an answer late: the program ends in it, and systemd starts the run
/// again, which reads logind anew and warns anew, so that a version written
/// never stays unrun.
pub fn run(seat: &mut impl Seat, restarting: &Restarting, kept: &mut Kept) -> Result<Ran, Error> {
    let deadline = kept.deadline(restarting.deadline);
    kept.deadline = Some(deadline);
    // The moment last said to be waited for, so that each is said once.
    let mut waited: Option<Timestamp> = None;
    loop {
        let (now, awake) = (seat.now(), seat.awake()?);
        let facts = Facts {
            now,
            deadline,
            policy: &restarting.policy,
            zone: &restarting.zone,
            unlock: restarting.unlock,
            person: seat.person()?,
            inhibited: seat.inhibited()?,
            warned: kept.warned.map(|warned| warned_at(now, awake, warned)),
        };
        match decided(&facts) {
            Decision::Restart(inhibitors) => {
                said(&restarted(&facts, inhibitors));
                return Ok(Ran::Restarts(inhibitors));
            }
            Decision::Warn(at) => {
                said(&format!(
                    "a new version is written: this machine restarts at {at}, unless an \
                     inhibitor postpones it, until its deadline {}",
                    deadline.at
                ));
                kept.warned = Some(awake);
                if seat.wait(Some(at))? == Woken::Reasons {
                    return Ok(Ran::Reasons);
                }
            }
            Decision::Wait(until) => {
                if let Some(until) = until.filter(|until| waited != Some(*until)) {
                    said(&waiting(&facts, until));
                    waited = Some(until);
                }
                if seat.wait(until)? == Woken::Reasons {
                    return Ok(Ran::Reasons);
                }
            }
        }
    }
}

/// The moment of the wall clock `now` shows the warning was given at: as
/// long before `now` as the machine has been awake since it, `awake` then
/// and `warned` at the warning -- so that a clock set forward or back
/// since moves the warning with it, and a person always has the quarter of
/// an hour awake that [`decided`] counts from it.
fn warned_at(now: Timestamp, awake: Duration, warned: Duration) -> Timestamp {
    let since =
        SignedDuration::try_from(awake.saturating_sub(warned)).unwrap_or(SignedDuration::MAX);
    now.checked_sub(since).unwrap_or(Timestamp::MIN)
}

/// What a restart says of itself: the moment it comes, by the clock the
/// windows and the deadline are of, and why then.
fn restarted(facts: &Facts<'_>, inhibitors: Inhibitors) -> String {
    match inhibitors {
        Inhibitors::Overridden => format!(
            "at {}, the deadline {} of the version written has come: this machine restarts \
             into it, every inhibitor overridden",
            facts.now, facts.deadline.at
        ),
        Inhibitors::Honoured => format!(
            "at {}, this machine restarts into the version written, as its maintenance or its \
             person allows",
            facts.now
        ),
    }
}

/// What a wait for `until` says, once for each moment: when the restart
/// comes at the earliest, and what holds it until then.
fn waiting(facts: &Facts<'_>, until: Timestamp) -> String {
    let why = match facts.policy {
        Policy::Windows(_) if until == facts.deadline.at => "its deadline",
        Policy::Windows(_) => "in its maintenance window",
        Policy::Session => "as a person's inhibitor or the warning allows",
    };
    format!(
        "at {}, the version written restarts this machine at {until} at the earliest, {why}",
        facts.now
    )
}

/// `text`, said as a warning: what a person or an administrator reads.
fn said(text: &str) {
    crate::program::say(Priority::Warning, format_args!("{text}"));
}

/// logind on a bus, and the timer the restart waits on.
#[derive(Debug)]
pub struct Logind {
    /// The connection.
    connection: Connection,
    /// The timer of the wall clock.
    timer: File,
    /// The reasons' directory, watched by inotify(7).
    reasons: std::os::fd::OwnedFd,
    /// What the three are watched by.
    epoll: std::os::fd::OwnedFd,
}

/// The directory of the reasons to start the machine again, watched by
/// inotify(7): a name made, taken away or moved, a file written. Watched
/// before the reasons are read, so that no change after the read goes
/// unseen.
#[derive(Debug)]
pub struct Reasons(std::os::fd::OwnedFd);

impl Reasons {
    /// The wait until the directory watched changes: what a run whose
    /// reasons a later push's writer took away as it began to overwrite the
    /// version they named does, until that writer leaves the reason of the
    /// version it wrote -- or the machine stops.
    ///
    /// # Errors
    ///
    /// [`Error::Wait`] where the wait cannot be had.
    pub fn changed(self) -> Result<(), Error> {
        let Self(watch) = self;
        let epoll = epoll::create()?;
        epoll::add(
            &epoll,
            watch.as_fd(),
            Event {
                flags: EventFlags::IN,
                data: REASONS,
            },
        )?;
        let mut events = Events::with_capacity(1);
        epoll::wait(&epoll, &mut events, None)?;
        Ok(())
    }

    /// `directory` watched from now on.
    ///
    /// # Errors
    ///
    /// [`Error::Wait`] where inotify cannot be had, or the directory is not
    /// there.
    pub fn watched(directory: &std::path::Path) -> Result<Self, Error> {
        use atomos_syscall::fs::inotify::{self, CreateFlags, WatchFlags};

        let watch = inotify::init(CreateFlags::CLOEXEC | CreateFlags::NONBLOCK)?;
        inotify::add_watch(
            &watch,
            directory,
            WatchFlags::CREATE
                | WatchFlags::DELETE
                | WatchFlags::MOVED_FROM
                | WatchFlags::MOVED_TO
                | WatchFlags::CLOSE_WRITE,
        )?;
        Ok(Self(watch))
    }
}

/// The number the connection is watched under.
const BUS: u64 = 0;

/// The number the timer is watched under.
const TIMER: u64 = 1;

/// The number the reasons' directory is watched under.
const REASONS: u64 = 2;

impl Logind {
    /// logind on the bus at `address`: the changes it announces asked for,
    /// and `reasons` waited on with them.
    ///
    /// # Errors
    ///
    /// [`Error`] where the bus, the timer or the wait cannot be had.
    pub fn open(address: &str, reasons: Reasons) -> Result<Self, Error> {
        let Reasons(watch) = reasons;
        let mut connection = Connection::open(address, ANSWER)?;
        for member in ["SessionNew", "SessionRemoved"] {
            let rule = MatchRule::new()
                .kind(Kind::Signal)
                .sender(LOGIND)?
                .interface(MANAGER)?
                .member(member)?
                .path(MANAGER_PATH)?;
            connection.add_match(&rule, ANSWER)?;
        }
        let changed = MatchRule::new()
            .kind(Kind::Signal)
            .sender(LOGIND)?
            .interface(PROPERTIES)?
            .member("PropertiesChanged")?
            .path(MANAGER_PATH)?;
        connection.add_match(&changed, ANSWER)?;
        let timer = File::from(timerfd_create(
            TimerfdClockId::Realtime,
            TimerfdFlags::CLOEXEC | TimerfdFlags::NONBLOCK,
        )?);
        let epoll = epoll::create()?;
        for (watched, data) in [
            (connection.as_fd(), BUS),
            (timer.as_fd(), TIMER),
            (watch.as_fd(), REASONS),
        ] {
            epoll::add(
                &epoll,
                watched,
                Event {
                    flags: EventFlags::IN,
                    data,
                },
            )?;
        }
        Ok(Self {
            connection,
            timer,
            reasons: watch,
            epoll,
        })
    }

    /// The manager's `member`, with `body`.
    fn call(&mut self, member: &'static str, body: Vec<Value>) -> Result<Message, Error> {
        let call = Message::method_call(MANAGER_PATH, member)?
            .with_interface(MANAGER)?
            .with_destination(LOGIND)?
            .with_body(body)?;
        Ok(self.connection.call(&call, ANSWER)?)
    }
}

impl Seat for Logind {
    fn now(&self) -> Timestamp {
        Timestamp::now()
    }

    fn awake(&self) -> Result<Duration, Error> {
        let awake = clock_gettime(ClockId::Monotonic)?;
        Ok(Duration::new(
            u64::try_from(awake.tv_sec).unwrap_or_default(),
            u32::try_from(awake.tv_nsec).unwrap_or_default(),
        ))
    }

    fn person(&mut self) -> Result<bool, Error> {
        let sessions = self.call("ListSessions", Vec::new())?;
        let paths: Vec<String> = sessions
            .body()?
            .first()
            .and_then(Value::array)
            .ok_or(Error::Answer("ListSessions"))?
            .items()
            .iter()
            .map(|session| {
                session
                    .fields()
                    .and_then(|fields| fields.get(4))
                    .and_then(Value::object_path)
                    .map(|path| {
                        let path: &str = path;
                        path.to_owned()
                    })
                    .ok_or(Error::Answer("ListSessions"))
            })
            .collect::<Result<_, _>>()?;
        for path in paths {
            let class = match self
                .connection
                .property(LOGIND, &path, SESSION, "Class", ANSWER)
            {
                Ok(class) => class,
                // A session that ended between the list and the question:
                // nobody's, as logind refuses to say of one it no longer has.
                Err(atomos_dbus::connection::Error::Refused { .. }) => continue,
                Err(other) => return Err(other.into()),
            };
            if class.string() == Some("user") {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn inhibited(&mut self) -> Result<bool, Error> {
        let held =
            self.connection
                .property(LOGIND, MANAGER_PATH, MANAGER, "BlockInhibited", ANSWER)?;
        let held = held.string().ok_or(Error::Answer("BlockInhibited"))?;
        Ok(held.split(':').any(|what| what == "shutdown"))
    }

    fn wait(&mut self, until: Option<Timestamp>) -> Result<Woken, Error> {
        // What came while a question waited for its answer is a change,
        // which ends the wait at once -- a change of the reasons, asked of
        // the kernel all the same, first.
        let pending = self.connection.pending();
        let moment = until.filter(|_| !pending).map_or(
            Timespec {
                tv_sec: 0,
                tv_nsec: 0,
            },
            // To the nanosecond: a moment cut to its second would wake the
            // run before it, to find it not yet come. Nought disarms: a
            // moment past is the first second.
            |until| match until.as_second() {
                ..1 => Timespec {
                    tv_sec: 1,
                    tv_nsec: 0,
                },
                second => Timespec {
                    tv_sec: second,
                    tv_nsec: i64::from(until.subsec_nanosecond()),
                },
            },
        );
        timerfd_settime(
            &self.timer,
            TimerfdTimerFlags::ABSTIME | TimerfdTimerFlags::CANCEL_ON_SET,
            &Itimerspec {
                it_interval: Timespec {
                    tv_sec: 0,
                    tv_nsec: 0,
                },
                it_value: moment,
            },
        )?;
        let mut events = Events::with_capacity(3);
        let at_once = Timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        epoll::wait(&self.epoll, &mut events, pending.then_some(&at_once))?;
        if events.iter().any(|event| event.data == REASONS) {
            // What changed, read as the kernel told it: the run ends at
            // any change, whichever reason it was of.
            let mut told = [0_u8; 4096];
            atomos_syscall::fs::inotify::read(&self.reasons, &mut told)?;
            return Ok(Woken::Reasons);
        }
        // Expired, or cancelled by the clock set: read either way, so
        // that the next wait starts clear.
        let mut expiries = [0_u8; 8];
        let _ = (&self.timer).read(&mut expiries);
        self.drained()?;
        Ok(Woken::Decide)
    }
}

impl Logind {
    /// Every message the bus sent, read and passed over: each is a change,
    /// which the next decision asks after.
    fn drained(&mut self) -> Result<(), Error> {
        while self.connection.receive(Duration::ZERO)?.is_some() {}
        Ok(())
    }
}
