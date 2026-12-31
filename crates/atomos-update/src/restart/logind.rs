// SPDX-License-Identifier: Apache-2.0

//! The restart's run against logind on the system bus (M9.63): what it
//! reads, what it waits for, and the moment it ends at. It asks logind for
//! nothing and systemd's manager for nothing: the run ends at the moment
//! [`decided`] restarts the machine, and its unit's success starts the
//! unit systemd starts the machine again as it succeeds
//! (`atomos-update-reboot.service`, `SuccessAction=reboot`) -- on a server
//! of a site's cluster once the cluster's admission let it.
//!
//! - **A person's session there** is a session of logind's of the class
//!   `user`, on a seat and not remote (`ListSessions`, each session's
//!   `Class` and `Remote`, decided by `in_front`): a greeter's or a
//!   background session is nobody, and so is a login from afar -- an
//!   administrator's over SSH.
//! - **An inhibitor held** is `shutdown` among the manager's
//!   `BlockInhibited`: a block inhibitor on shutdown, whoever holds it --
//!   the session manager's for an unsaved document or work that writes
//!   (decision 0209). Before the deadline the run waits while one is held;
//!   systemd's restart is gated by none of logind's, so the run is what
//!   honours them.
//! - **It waits** on the bus, on a timer of the wall clock and on the
//!   reasons' directory at once, each a source of the one event loop,
//!   atomos-event-loop (decision 0149; [`Logind::wait`]): every change
//!   logind announces -- a session new or gone, the inhibitors changed --
//!   the moment the decision named, and the wall clock set (a timer of the
//!   wall clock, [`atomos_event_loop::TimerClock::Realtime`]), each wakes
//!   it to decide again. No
//!   question is asked again on a schedule. A change of the reasons'
//!   directory ([`atomos_event_loop::FileWatch`]) -- a later push's writer
//!   taking them away as it begins to overwrite the version, or leaving
//!   one -- ends it, to be decided anew by the version then written
//!   ([`Ran::Reasons`]), by what the runs keep ([`Kept`]): the deadline of
//!   the oldest version not yet run, which a later version never moves
//!   later, and the warning said, which a later version does not say anew
//!   -- so that a stream of pushes never puts the restart off past the
//!   first deadline and one warning (decision 0067, amended 2026-12-29).
//! - **The warning's quarter of an hour is the machine's time awake**
//!   (`CLOCK_MONOTONIC`, [`Seat::awake`]), never the wall clock's: the
//!   deadline is a moment of the wall clock, and a clock set forward
//!   brings it nearer, but a person warned has fifteen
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

use std::convert::Infallible;
use std::os::fd::AsFd as _;
use std::time::Duration;

use atomos_dbus::connection::Connection;
use atomos_dbus::matching::MatchRule;
use atomos_dbus::message::{Kind, Message};
use atomos_dbus::value::Value;
use atomos_event_loop::{
    EventLoop, FileChange, FileWatch, Generic, Moment, PostAction, RegistrationToken,
    TimeoutAction, Timer,
};
use atomos_journal::Priority;
use atomos_journal::message::update;
use atomos_namespace::{ReverseDomainName, Standard};
use atomos_syscall::time::{ClockId, clock_gettime};
use jiff::{SignedDuration, Timestamp};

use super::{Decision, Facts, Inhibitors, Policy, decided};
use crate::deadline::Deadline;

/// logind's name on the system bus.
pub const LOGIND: &str = "org.freedesktop.login1";

/// logind's manager.
pub const MANAGER_PATH: &str = "/org/freedesktop/login1";

/// The manager's interface.
pub const MANAGER: ReverseDomainName =
    ReverseDomainName::standard(Standard::FreeDesktop, "org.freedesktop.login1.Manager");

/// A session's interface.
pub const SESSION: ReverseDomainName =
    ReverseDomainName::standard(Standard::FreeDesktop, "org.freedesktop.login1.Session");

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
    /// The clock.
    #[error("the restart's wait failed")]
    Wait(#[from] atomos_syscall_process::Errno),
    /// The event loop it waits on, its timer, the reasons' watch or another
    /// source of it.
    #[error("the restart's wait failed")]
    Loop(#[from] atomos_event_loop::Error),
    /// The bus's descriptor, which the loop waits on beside the
    /// connection's own.
    #[error("the bus could not be waited on")]
    Duplicated(#[source] std::io::Error),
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

/// What the machine restarts by: its policy, and the deadline of the
/// version written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Restarting {
    /// How it restarts.
    pub policy: Policy,
    /// The version's deadline: none for one not marked security-critical.
    pub deadline: Option<Deadline>,
}

/// What the restart's runs carry over a change of the reasons, from the
/// version first written on to each written over it until the machine
/// restarts (decision 0067, amended 2026-12-29): so that a stream of pushes
/// never puts a restart off -- it comes no later than the first deadline
/// and one warning.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Kept {
    /// The deadline of the oldest version written and not yet run, as each
    /// version written over it kept it ([`crate::deadline::kept_over`]):
    /// none while none had one.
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
    pub fn deadline(&self, written: Option<Deadline>) -> Option<Deadline> {
        crate::deadline::kept_over(self.deadline, written)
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
    kept.deadline = deadline;
    // The moment last said to be waited for, so that each is said once.
    let mut waited: Option<Timestamp> = None;
    loop {
        let (now, awake) = (seat.now(), seat.awake()?);
        let facts = Facts {
            now,
            deadline,
            policy: restarting.policy,
            person: seat.person()?,
            inhibited: seat.inhibited()?,
            warned: kept.warned.map(|warned| warned_at(now, awake, warned)),
        };
        match decided(&facts) {
            Decision::Restart(inhibitors) => {
                said(&update::RESTART_COMES, &restarted(&facts, inhibitors));
                return Ok(Ran::Restarts(inhibitors));
            }
            Decision::Warn(at) => {
                said(&update::RESTART_WARNED, &warning(at, deadline));
                kept.warned = Some(awake);
                if seat.wait(Some(at))? == Woken::Reasons {
                    return Ok(Ran::Reasons);
                }
            }
            Decision::Wait(until) => {
                if let Some(until) = until.filter(|until| waited != Some(*until)) {
                    said(&update::RESTART_AWAITED, &waiting(&facts, until));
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

/// What the warning of a restart at `at` says: that an inhibitor
/// postpones it -- until the version's deadline, where it has one.
fn warning(at: Timestamp, deadline: Option<Deadline>) -> String {
    match deadline {
        Some(deadline) => format!(
            "a new version is written: this machine restarts at {at}, unless an inhibitor \
             postpones it, until its deadline {}",
            deadline.at
        ),
        None => format!(
            "a new version is written: this machine restarts at {at}, unless an inhibitor \
             postpones it"
        ),
    }
}

/// The moment `at` on the wall clock as the standard library says one: the
/// clock's start for a moment before it, which is past as well.
fn system_time(at: Timestamp) -> std::time::SystemTime {
    Duration::try_from(at.as_duration())
        .ok()
        .and_then(|since| std::time::SystemTime::UNIX_EPOCH.checked_add(since))
        .unwrap_or(std::time::SystemTime::UNIX_EPOCH)
}

/// What a restart says of itself: the moment it comes, by the clock the
/// deadline is of, and why then.
fn restarted(facts: &Facts, inhibitors: Inhibitors) -> String {
    match (inhibitors, facts.deadline) {
        (Inhibitors::Overridden, Some(deadline)) => format!(
            "at {}, the deadline {} of the version written has come: this machine restarts \
             into it, every inhibitor overridden",
            facts.now, deadline.at
        ),
        _ => format!(
            "at {}, this machine restarts into the version written, as no inhibitor holds it",
            facts.now
        ),
    }
}

/// What a wait for `until` says, once for each moment: when the restart
/// comes at the latest -- the deadline -- or at the earliest -- the
/// warning's end -- and what holds it until then.
fn waiting(facts: &Facts, until: Timestamp) -> String {
    let why = match facts.deadline {
        Some(deadline) if until == deadline.at => {
            "its deadline, as an inhibitor holds it until then"
        }
        _ => "as the warning or an inhibitor allows",
    };
    format!(
        "at {}, the version written restarts this machine at {until} at the earliest, {why}",
        facts.now
    )
}

/// `text`, said as a warning, `message` of the updater's catalogue: what a
/// person or an administrator reads.
fn said(message: &'static atomos_journal::message::Message, text: &str) {
    atomos_journal::say(Priority::Warning, message, text);
}

/// logind on a bus, and the loop the restart waits on: the bus, a timer of
/// the wall clock and the reasons' directory, each a source of it.
#[derive(Debug)]
pub struct Logind {
    /// The connection.
    connection: Connection,
    /// The timer of the wall clock for the moment the last wait named,
    /// while it is in the loop: told as the clock reads that moment, or
    /// whenever the clock is set.
    timer: Option<RegistrationToken>,
    /// The loop the three are sources of: the one [`Reasons`] made.
    events: EventLoop<Woke>,
}

/// What woke a wait on the run's loop.
#[derive(Debug, Default)]
struct Woke {
    /// The first change of the reasons' directory told, where one was.
    reasons: Option<FileChange>,
}

/// The directory of the reasons to start the machine again, watched by
/// atomos-event-loop's [`FileWatch`] on the run's one loop, which
/// [`Logind::open`] adds the bus and the timer to: every change told of
/// it -- a name made, taken away or moved, a file written, changes lost,
/// the directory itself gone -- ends a wait. Watched before the reasons
/// are read, so that no change after the read goes unseen; and waited on
/// by the thread that watched it, whose watches share one inotify
/// instance.
#[derive(Debug)]
pub struct Reasons {
    /// The run's loop, the watch a source of it.
    events: EventLoop<Woke>,
}

impl Reasons {
    /// The wait until the directory watched changes, and the first change
    /// told: what a run whose reasons a later push's writer took away as it
    /// began to overwrite the version they named does, until that writer
    /// leaves the reason of the version it wrote -- or the machine stops.
    ///
    /// # Errors
    ///
    /// [`Error::Loop`] where the wait cannot be had.
    pub fn changed(self) -> Result<FileChange, Error> {
        let Self { mut events } = self;
        let mut woke = Woke::default();
        loop {
            events.dispatch(None, &mut woke)?;
            if let Some(change) = woke.reasons.take() {
                return Ok(change);
            }
        }
    }

    /// `directory` watched from now on.
    ///
    /// # Errors
    ///
    /// [`Error::Loop`] where the loop or the watch cannot be had: the
    /// directory not there, or the user's inotify instances or watches all
    /// taken.
    pub fn watched(directory: &std::path::Path) -> Result<Self, Error> {
        let events = EventLoop::new()?;
        // Whichever change it is, the reasons are read anew: the first one
        // kept, to say what woke the wait.
        let on_change = |change, woke: &mut Woke| {
            woke.reasons.get_or_insert(change);
        };
        events
            .handle()
            .insert_source(FileWatch::directory(directory)?, on_change)?;
        Ok(Self { events })
    }
}

impl Logind {
    /// logind on the bus at `address`: the changes it announces asked for,
    /// and `reasons` waited on with them -- its loop the run's, the bus and
    /// the timer added to it.
    ///
    /// # Errors
    ///
    /// [`Error`] where the bus, the timer or the loop cannot be had.
    pub fn open(address: &str, reasons: Reasons) -> Result<Self, Error> {
        let Reasons { events } = reasons;
        let mut connection = Connection::open(address, ANSWER)?;
        for member in ["SessionNew", "SessionRemoved"] {
            let rule = MatchRule::new()
                .kind(Kind::Signal)
                .sender(LOGIND)?
                .interface(MANAGER.word())?
                .member(member)?
                .path(MANAGER_PATH)?;
            connection.add_match(&rule, ANSWER)?;
        }
        let changed = MatchRule::new()
            .kind(Kind::Signal)
            .sender(LOGIND)?
            .interface(atomos_dbus::specified::PROPERTIES.word())?
            .member("PropertiesChanged")?
            .path(MANAGER_PATH)?;
        connection.add_match(&changed, ANSWER)?;
        let handle = events.handle();
        // A change of logind's, or the moment named or the clock set: woken
        // to decide again. What came is read as the wait ends ([`drained`]),
        // the timer by its own source.
        let socket = connection.as_fd();
        let bus = socket.try_clone_to_owned().map_err(Error::Duplicated)?;
        handle.insert_source(Generic::<_, Infallible>::new(bus), |_, _: &mut Woke| {
            Ok(PostAction::Continue)
        })?;
        Ok(Self {
            connection,
            timer: None,
            events,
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

    /// The `property` of the session at `path`: none where the session
    /// ended between the list and the question, as logind refuses to say
    /// of one it no longer has.
    fn of_session(&mut self, path: &str, property: &str) -> Result<Option<Value>, Error> {
        match self
            .connection
            .property(LOGIND, path, SESSION, property, ANSWER)
        {
            Ok(value) => Ok(Some(value)),
            Err(atomos_dbus::connection::Error::Refused { .. }) => Ok(None),
            Err(other) => Err(other.into()),
        }
    }
}

/// Whether a session of logind's on `seat`, of the class `class` and
/// `remote` as logind says, is a person in front of the machine (M9.63):
/// a session of the class `user`, on a seat, and not remote. A greeter's
/// or a background session is nobody, and so is a login from afar -- an
/// administrator's over SSH, which `pam_systemd` registers as a `user`
/// session too, `Remote` and on no seat -- as nobody of it sits at the
/// screen to be warned.
fn in_front(seat: &str, class: Option<&str>, remote: Option<bool>) -> bool {
    !seat.is_empty() && class == Some("user") && remote == Some(false)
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
        // Each session's seat and path: `(id, uid, user, seat, path)`.
        let listed: Vec<(String, String)> = sessions
            .body()?
            .first()
            .and_then(Value::array)
            .ok_or(Error::Answer("ListSessions"))?
            .items()
            .iter()
            .map(|session| {
                let fields = session.fields();
                let seat = fields
                    .and_then(|fields| fields.get(3))
                    .and_then(Value::string)
                    .ok_or(Error::Answer("ListSessions"))?;
                let path = fields
                    .and_then(|fields| fields.get(4))
                    .and_then(Value::object_path)
                    .ok_or(Error::Answer("ListSessions"))?;
                let path: &str = path;
                Ok((seat.to_owned(), path.to_owned()))
            })
            .collect::<Result<_, Error>>()?;
        for (seat, path) in listed {
            // A session on no seat -- a login over the network, an
            // administrator's over SSH -- is nobody in front of the
            // machine, and nothing more of it is asked.
            if seat.is_empty() {
                continue;
            }
            let Some(class) = self.of_session(&path, "Class")? else {
                continue;
            };
            // Of another class, nobody: whether it is remote is not asked.
            if class.string() != Some("user") {
                continue;
            }
            let Some(remote) = self.of_session(&path, "Remote")? else {
                continue;
            };
            if in_front(&seat, class.string(), remote.boolean()) {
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
        // To the nanosecond: a moment cut to its second would wake the run
        // before it, to find it not yet come. A moment past is due at once.
        // The last wait's timer, where it did not fire, gives way to this
        // one's.
        let handle = self.events.handle();
        match self.timer.take().map(|timer| handle.remove(timer)) {
            None | Some(Ok(()) | Err(atomos_event_loop::Error::Stale)) => {}
            Some(Err(error)) => return Err(error.into()),
        }
        if let Some(until) = until {
            let timer = Timer::at(Moment::Realtime(system_time(until)));
            let told = |_, _: &mut Woke| TimeoutAction::Drop;
            self.timer = Some(handle.insert_source(timer, told)?);
        }
        let mut woke = Woke::default();
        self.events
            .dispatch(pending.then_some(Duration::ZERO), &mut woke)?;
        if woke.reasons.is_some() {
            return Ok(Woken::Reasons);
        }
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

#[cfg(test)]
mod tests {
    use super::in_front;

    #[test]
    fn a_session_counts_as_a_person_only_at_a_seat_of_the_class_user_and_not_remote() {
        // Requirement: M9.63 -- the restart waits for a person in
        // front of the machine, never for a login from afar. Technique:
        // decision table over the seat, the class and `Remote`, each as
        // logind may answer it. Oracle: logind's D-Bus API
        // (org.freedesktop.login1(5)): an SSH login through `pam_systemd`
        // is of the class `user`, `Remote` and on no seat.
        assert!(in_front("seat0", Some("user"), Some(false)));
        // An administrator over SSH.
        assert!(!in_front("", Some("user"), Some(true)));
        // Remote, yet on a seat.
        assert!(!in_front("seat0", Some("user"), Some(true)));
        // On no seat, though not remote: a session of a service.
        assert!(!in_front("", Some("user"), Some(false)));
        for nobody in ["greeter", "background", "manager", "lock-screen"] {
            assert!(!in_front("seat0", Some(nobody), Some(false)), "{nobody}");
        }
        // An answer of another type than logind's is no person.
        assert!(!in_front("seat0", None, Some(false)));
        assert!(!in_front("seat0", Some("user"), None));
    }
}
