// SPDX-License-Identifier: Apache-2.0

//! The restart's run against logind on the system bus (M9.63): what it
//! asks, what it waits for, and the restart it asks for.
//!
//! - **A person's session there** is a session of logind's of the class
//!   `user` (`ListSessions`, each session's `Class`): a greeter's or a
//!   background session is nobody.
//! - **An inhibitor held** is `shutdown` among the manager's
//!   `BlockInhibited`: a block inhibitor on shutdown, whoever holds it.
//! - **The restart before the deadline** is logind's `RebootWithFlags`
//!   without a flag: since systemd 257 logind honours a block inhibitor for
//!   a privileged caller too, and refuses the call while one is held
//!   (org.freedesktop.login1(5)).
//! - **The restart at the deadline** starts `reboot.target` through
//!   systemd's manager ([`SYSTEMD`], `StartUnit` in the mode
//!   `replace-irreversibly`), as `systemctl reboot` does when logind may
//!   not be asked: logind's inhibitors do not gate it. logind's own
//!   override, `SD_LOGIND_SKIP_INHIBITORS`, is not taken: against a block
//!   inhibitor logind asks polkit for it even of root, and a machine
//!   without polkit is refused.
//! - **It waits** on the bus and on a timer of the wall clock at once
//!   ([`Logind::wait`]): every change logind announces -- a session new or
//!   gone, the inhibitors changed -- the moment the decision named, and the
//!   wall clock set (`TFD_TIMER_CANCEL_ON_SET`), each wakes it to decide
//!   again. No question is asked again on a schedule.
//!
//! [`run`] is the loop, over the [`Seat`] each [`Reach`] gives it: logind
//! on a machine's bus ([`Bus`]), a stand-in in the tests. A seat that fails
//! is reached anew after a pause, so that a bus or a logind restarted, or
//! an answer late on a loaded machine, never leaves a version unrun.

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
    Itimerspec, TimerfdClockId, TimerfdFlags, TimerfdTimerFlags, Timespec, timerfd_create,
    timerfd_settime,
};
use jiff::Timestamp;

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

/// systemd's manager: its name, its path and its interface on the system
/// bus.
pub const SYSTEMD: (&str, &str, &str) = (
    "org.freedesktop.systemd1",
    "/org/freedesktop/systemd1",
    "org.freedesktop.systemd1.Manager",
);

/// The target the restart at the deadline starts, and the job's mode: one
/// no later job may cancel.
pub const REBOOT_TARGET: (&str, &str) = ("reboot.target", "replace-irreversibly");

/// How long logind is given to answer a question.
const ANSWER: Duration = Duration::from_secs(25);

/// Why the restart's run ended without a restart.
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
    /// Restart the machine as `inhibitors` says: whether it was asked.
    ///
    /// # Errors
    ///
    /// [`Error`] where it could not be asked, or refused.
    fn restart(&mut self, inhibitors: Inhibitors) -> Result<(), Error>;
    /// Wait until `until`, or a change, or the wall clock set.
    ///
    /// # Errors
    ///
    /// [`Error`] where it could not wait.
    fn wait(&mut self, until: Option<Timestamp>) -> Result<(), Error>;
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

/// How the restart reaches logind: anew after the one it asked failed --
/// the bus or logind restarted, an answer that did not come in time -- and
/// the pause it makes before it does.
pub trait Reach {
    /// What it reaches.
    type Seat: Seat;
    /// logind, reached anew.
    ///
    /// # Errors
    ///
    /// [`Error`] where it could not be reached.
    fn reach(&mut self) -> Result<Self::Seat, Error>;
    /// Wait `pause` before reaching it again.
    fn pause(&mut self, pause: Duration);
}

/// The first pause after logind failed the run, doubled at each failure in
/// a row up to [`LONGEST_PAUSE`].
pub const FIRST_PAUSE: Duration = Duration::from_secs(1);

/// The longest pause between two attempts: a minute, so that a version
/// whose deadline came is run at most a minute after logind is back.
pub const LONGEST_PAUSE: Duration = Duration::from_secs(60);

/// The restart's run: decided at each moment and change until the machine
/// is restarted, each warning and each restart refused said. Where logind
/// fails it -- the bus or logind restarted, an answer late, a restart
/// refused over every inhibitor -- it is said, and logind reached anew
/// after a pause ([`FIRST_PAUSE`], doubled up to [`LONGEST_PAUSE`]) and
/// asked again, the warning said kept: the run ends at the restart alone,
/// for a version written is never to stay unrun.
pub fn run(reach: &mut impl Reach, restarting: &Restarting) {
    let mut kept = Kept {
        warned: None,
        waited: None,
        pause: FIRST_PAUSE,
    };
    loop {
        let ended = reach
            .reach()
            .and_then(|mut seat| decide(&mut seat, restarting, &mut kept));
        let Err(failed) = ended else {
            return;
        };
        crate::program::say(
            Priority::Error,
            format_args!(
                "the restart is asked again in {} s: {}",
                kept.pause.as_secs(),
                atomos_error::said(&failed)
            ),
        );
        reach.pause(kept.pause);
        kept.pause = kept.pause.saturating_mul(2).min(LONGEST_PAUSE);
    }
}

/// What the run keeps from one seat to the next.
struct Kept {
    /// When the person was warned.
    warned: Option<Timestamp>,
    /// The moment it last said it waits for, so that each is said once.
    waited: Option<Timestamp>,
    /// The pause before logind is reached anew, which a wait the seat
    /// completed resets.
    pause: Duration,
}

/// The run over one `seat`: decided at each moment and change until the
/// machine is restarted, or the seat fails. What is `kept` outlives it: the
/// warning said, the moment last waited for, and the pause, which a wait
/// the seat completed resets -- a seat that answers and refuses every
/// restart is paused for longer each time, never asked again at once.
fn decide(seat: &mut impl Seat, restarting: &Restarting, kept: &mut Kept) -> Result<(), Error> {
    loop {
        let facts = Facts {
            now: seat.now(),
            deadline: restarting.deadline,
            policy: &restarting.policy,
            zone: &restarting.zone,
            unlock: restarting.unlock,
            person: seat.person()?,
            inhibited: seat.inhibited()?,
            warned: kept.warned,
        };
        match decided(&facts) {
            Decision::Restart(inhibitors) => match seat.restart(inhibitors) {
                Ok(()) => {
                    said(&restarted(&facts, inhibitors));
                    return Ok(());
                }
                // Refused over every inhibitor: nothing the run waits for
                // changes that -- logind shutting down already, or refusing
                // root -- so it is asked again after a pause.
                Err(refused) if inhibitors == Inhibitors::Overridden => return Err(refused),
                // Held by an inhibitor taken since it was asked: decided
                // again at its change, or at the deadline.
                Err(refused) => {
                    crate::program::say(
                        Priority::Notice,
                        format_args!(
                            "the restart was refused, and is asked again at a change or at the \
                             deadline: {}",
                            atomos_error::said(&refused)
                        ),
                    );
                    seat.wait(Some(restarting.deadline.at))?;
                    kept.pause = FIRST_PAUSE;
                }
            },
            Decision::Warn(at) => {
                said(&format!(
                    "a new version is written: this machine restarts at {at}, unless an \
                     inhibitor postpones it, until its deadline {}",
                    restarting.deadline.at
                ));
                kept.warned = Some(facts.now);
                seat.wait(Some(at))?;
                kept.pause = FIRST_PAUSE;
            }
            Decision::Wait(until) => {
                if let Some(until) = until.filter(|until| kept.waited != Some(*until)) {
                    said(&waiting(&facts, until));
                    kept.waited = Some(until);
                }
                seat.wait(until)?;
                kept.pause = FIRST_PAUSE;
            }
        }
    }
}

/// logind on the system bus at an address, reached anew by opening it.
#[derive(Debug, Clone, Copy)]
pub struct Bus<'a> {
    /// The bus's address.
    pub address: &'a str,
}

impl Reach for Bus<'_> {
    type Seat = Logind;

    fn reach(&mut self) -> Result<Logind, Error> {
        Logind::open(self.address)
    }

    fn pause(&mut self, pause: Duration) {
        std::thread::sleep(pause);
    }
}

/// What a restart says of itself: the moment it is asked, by the clock the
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
    /// What both are watched by.
    epoll: std::os::fd::OwnedFd,
}

/// The number the connection is watched under.
const BUS: u64 = 0;

/// The number the timer is watched under.
const TIMER: u64 = 1;

impl Logind {
    /// logind on the bus at `address`: the changes it announces asked for.
    ///
    /// # Errors
    ///
    /// [`Error`] where the bus, the timer or the wait cannot be had.
    pub fn open(address: &str) -> Result<Self, Error> {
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
        for (watched, data) in [(connection.as_fd(), BUS), (timer.as_fd(), TIMER)] {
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

    fn restart(&mut self, inhibitors: Inhibitors) -> Result<(), Error> {
        match inhibitors {
            Inhibitors::Honoured => self.call("RebootWithFlags", vec![0_u64.into()]).map(drop),
            Inhibitors::Overridden => {
                let (name, path, interface) = SYSTEMD;
                let (target, mode) = REBOOT_TARGET;
                let call = Message::method_call(path, "StartUnit")?
                    .with_interface(interface)?
                    .with_destination(name)?
                    .with_body(vec![target.into(), mode.into()])?;
                self.connection
                    .call(&call, ANSWER)
                    .map(drop)
                    .map_err(Error::from)
            }
        }
    }

    fn wait(&mut self, until: Option<Timestamp>) -> Result<(), Error> {
        // What came while a question waited for its answer is a change.
        if self.connection.pending() {
            return self.drained();
        }
        let moment = until.map_or(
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
        let mut events = Events::with_capacity(2);
        epoll::wait(&self.epoll, &mut events, None)?;
        // Expired, or cancelled by the clock set: read either way, so
        // that the next wait starts clear.
        let mut expiries = [0_u8; 8];
        let _ = (&self.timer).read(&mut expiries);
        self.drained()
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
