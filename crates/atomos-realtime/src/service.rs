// SPDX-License-Identifier: Apache-2.0

//! The service on the system bus: RealtimeKit's interface,
//! `org.freedesktop.RealtimeKit1`, the one PipeWire's `module-rt` and
//! Mutter's KMS thread already ask through, answered by atomos's own grant
//! -- no RealtimeKit daemon, no polkit (decision 0253).
//!
//! - `MakeThreadRealtime(t thread, u priority)` and
//!   `MakeThreadRealtimeWithPID(t process, t thread, u priority)`: a thread
//!   of the caller's own process granted `SCHED_RR` at `priority` with
//!   `SCHED_RESET_ON_FORK` ([`crate::grant`]), where the caller is one that
//!   may ask ([`crate::caller`]). The process a call names must be the
//!   caller's: the bus's pidfd of it says which that is.
//! - `MakeThreadHighPriority` and its `WithPID` form, a raised nice level,
//!   are refused: the grant is realtime scheduling alone, and
//!   `MinNiceLevel` says 0.
//! - Each user's sound server holds at most [`crate::held::SOUND_SERVER`]
//!   threads at realtime, and their compositor [`crate::held::COMPOSITOR`].
//! - Where realtime threads keep ordinary ones from the processors, every
//!   thread granted is demoted and grants are refused for a while
//!   ([`crate::canary`]); where the canary or its watchdog cannot be
//!   scheduled as they must be, no thread is granted at all.
//! - The properties `MaxRealtimePriority` (20), `MinNiceLevel` (0) and
//!   `RTTimeUSecMax` (200000), which a caller reads to bound what it asks
//!   for and the `RLIMIT_RTTIME` it sets first; `Introspectable.Introspect`
//!   and the properties answered from the interface's one description
//!   ([`DESCRIBED`], `atomos_dbus::served`), as is every refusal of what
//!   the object does not have; and `Peer.Ping`, which the connection
//!   answers itself.
//!
//! A thread of a person's sound server refused as its person is at no
//! seat's screen is kept, and judged again -- by the same rules, the
//! person's place read afresh -- whenever logind saves one of the records
//! the judgment reads, of a session or of a person, as inotify(7) tells it
//! (`Records`): granted once the records say the person is at a seat's
//! screen, with no call of the sound server's (`Kept::wait`). The sound
//! server asks once, as it starts, and it starts with the person's first
//! login, before their session reaches the screen; a person who comes back
//! to the screen, or another who comes to it, is in the same place.
//!
//! Every grant and every refusal of the interface's methods is said in the
//! journal, with the thread, the process, the user and why, each user's
//! held to [`crate::rate`]'s limit, and those of callers the bus cannot
//! tell all together. One thread answers every call in the order it came;
//! the canary and its watchdog run on two more, on duty while a thread is
//! held or grants are refused, and otherwise waiting with no timer.
//!
//! **What a call costs** is bounded by what it is before it is read: a
//! call's body is decoded only where its signature is the method's, and
//! read in place for the names a property call gives, so that a call of
//! the bus's largest size costs that size and no more; and no refusal
//! repeats what a caller wrote.

use std::collections::BTreeSet;
use std::os::fd::{AsRawFd as _, OwnedFd};
use std::path::PathBuf;
use std::sync::{Mutex, MutexGuard, PoisonError, mpsc};
use std::thread::Builder;
use std::time::{Duration, Instant};

use atomos_dbus::connection::{self, Connection};
use atomos_dbus::description::{Access, Argument, Interface, Method, Object, Property};
use atomos_dbus::matching::MatchRule;
use atomos_dbus::message::{Kind, Message};
use atomos_dbus::served::{self, Failure, Implementation, Outcome};
use atomos_dbus::specified::{ACCESS_DENIED, BUS, INVALID_ARGS};
use atomos_dbus::value::Value;
use atomos_event_loop::{EventLoop, FileChange, FileWatch};
use atomos_journal::entry::{Entry, FieldName};
use atomos_journal::field::{Field, Technical};
use atomos_journal::message::realtime::{
    REALTIME_CALLER_AWAY, REALTIME_CALLER_NOT_ENTITLED, REALTIME_GRANTED, REALTIME_UNGUARDED,
};
use atomos_journal::notify::{self, Supervisor};
use atomos_journal::{Journal, Priority};
use atomos_namespace::{ReverseDomainName, Standard};
use atomos_peer::Roots;
use atomos_syscall::event::{PollFd, PollFlags};
use atomos_syscall::time::Timespec;
use atomos_syscall_process::Errno;

use crate::caller::{self, Asker};
use crate::canary::{self, Duty, Ending, Guard, Song, Unguarded, Watch};
use crate::grant::{self, Caller, MOST_PRIORITY, MOST_REALTIME_TIME, Scheduler};
use crate::held::Threads;
use crate::rate::{Admission, Rate};

/// The service's name on the system bus.
pub const NAME: &str = "org.freedesktop.RealtimeKit1";

/// Its one object.
pub const PATH: &str = "/org/freedesktop/RealtimeKit1";

/// Its interface.
pub const INTERFACE: ReverseDomainName =
    ReverseDomainName::standard(Standard::FreeDesktop, "org.freedesktop.RealtimeKit1");

/// The raised nice level the service grants: none.
pub const MIN_NICE_LEVEL: i32 = 0;

/// The system bus's policy of the name, a file of `system.d`: `account`
/// may own it, and anyone may call it -- the grant judges who is granted,
/// not the bus. The system bus refuses every call to a name by default
/// and reads such a file as XML, so the file says its origin in an XML
/// comment: a line of any other kind makes it no configuration at all,
/// which the bus skips and goes on refusing.
#[must_use]
pub fn policy(account: &str) -> String {
    format!(
        "<!-- Written by atomos: who may own and call the grant of realtime scheduling's \
         name on the system bus (decision 0253). Changes here are replaced on the next \
         build. -->\n\
         <busconfig>\n\
         \x20 <policy user=\"{account}\">\n\
         \x20   <allow own=\"{NAME}\"/>\n\
         \x20 </policy>\n\
         \x20 <policy context=\"default\">\n\
         \x20   <allow send_destination=\"{NAME}\"/>\n\
         \x20 </policy>\n\
         </busconfig>\n"
    )
}

/// How long the service waits for a call or a record saved before it
/// waits again: an hour, as nothing is due meanwhile.
const IDLE: Duration = Duration::from_secs(3600);

/// The most asks kept waiting at once, of every person together
/// (`Kept::wait`): each person's sound server keeps at most as many as it
/// is granted threads, and past this bound a new ask is refused as it is
/// and not kept -- never one kept before let go for it.
pub const MOST_KEPT: usize = 32;

/// `RequestName`'s flag that refuses to queue behind an owner.
const DO_NOT_QUEUE: u32 = 4;

/// `RequestName`'s answer of the primary owner.
const PRIMARY_OWNER: u32 = 1;

/// The interface, described once: what `Introspect` says, and what calls
/// and properties are held to ([`atomos_dbus::served`]).
pub const DESCRIBED: Interface = Interface::new(
    INTERFACE,
    &[
        Method::new(
            "MakeThreadRealtime",
            &[Argument::new("thread", "t"), Argument::new("priority", "u")],
            &[],
        ),
        Method::new(
            "MakeThreadRealtimeWithPID",
            &[
                Argument::new("process", "t"),
                Argument::new("thread", "t"),
                Argument::new("priority", "u"),
            ],
            &[],
        ),
        Method::new(
            "MakeThreadHighPriority",
            &[Argument::new("thread", "t"), Argument::new("priority", "i")],
            &[],
        ),
        Method::new(
            "MakeThreadHighPriorityWithPID",
            &[
                Argument::new("process", "t"),
                Argument::new("thread", "t"),
                Argument::new("priority", "i"),
            ],
            &[],
        ),
    ],
    &[],
    &[
        Property::new("MaxRealtimePriority", "i", Access::Read),
        Property::new("MinNiceLevel", "i", Access::Read),
        Property::new("RTTimeUSecMax", "x", Access::Read),
    ],
);

/// Why the service ended otherwise than with its bus.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The bus failed.
    #[error("the system bus failed")]
    Bus(#[from] connection::Error),
    /// Another process owns the service's name.
    #[error("{NAME} is owned by another process")]
    Taken,
    /// An answer could not be made.
    #[error("an answer could not be made")]
    Message(#[from] atomos_dbus::message::Error),
    /// An answer could not be made of what the grant gave.
    #[error("an answer could not be made")]
    Answer(#[from] served::Error),
    /// The interface's description breaks a rule of D-Bus's.
    #[error("the interface's description breaks a rule of D-Bus's")]
    Described(#[from] atomos_dbus::description::Error),
    /// The canary's or the watchdog's thread could not be started.
    #[error("the canary's or the watchdog's thread could not be started")]
    Thread(#[source] std::io::Error),
    /// logind's records could not be watched, or their watch read.
    #[error("logind's records could not be watched")]
    Records(#[source] atomos_event_loop::Error),
    /// A directory of logind's records went, and with it its watch.
    #[error("a directory of logind's records is gone")]
    Unwatched,
    /// The wait on the bus and the records failed.
    #[error("the wait on the bus and logind's records failed")]
    Wait(#[source] Errno),
}

/// The bounds the service holds callers to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bounds {
    /// The most calls a user is answered within a window.
    pub calls: u32,
    /// The window.
    pub window: Duration,
    /// The most threads each asker of a user holds at realtime.
    pub threads: Threads,
    /// The most asks kept waiting at once, of every person together.
    pub kept: usize,
}

impl Default for Bounds {
    /// RealtimeKit's [`crate::rate::MOST`] calls in [`crate::rate::WINDOW`];
    /// the threads each asker uses ([`Threads::default`]).
    fn default() -> Self {
        Self {
            calls: crate::rate::MOST,
            window: crate::rate::WINDOW,
            threads: Threads::default(),
            kept: MOST_KEPT,
        }
    }
}

/// What the service reads and asks.
#[derive(Debug)]
pub struct Settings<'a> {
    /// Where who asks is read: the control groups and logind's records.
    pub roots: Roots,
    /// The kernel's files of the processes, `/proc` on a machine.
    pub proc: PathBuf,
    /// What sets a thread's scheduling.
    pub scheduler: &'a dyn Scheduler,
    /// How long a call of the service's own to the bus is waited for.
    pub patience: Duration,
    /// The bounds callers are held to.
    pub bounds: Bounds,
    /// When the canary cheeps and is found starved.
    pub watch: Watch,
    /// The clock the canary, its watchdog and the refusals read:
    /// `Instant::now` on a machine. A test's stands in for a canary that
    /// does not run, as no test holds `CAP_SYS_NICE` to keep it from
    /// running.
    pub clock: fn() -> Instant,
}

/// The field of an entry that names the user it is of, by number.
pub const USER: FieldName = FieldName::new("ATOMOS_REALTIME_USER");

/// The field of an entry that names the thread it is of, by number: once
/// for each thread it names.
pub const THREAD: FieldName = FieldName::new("ATOMOS_REALTIME_THREAD");

/// The field of an entry that names the process it is of, by number.
pub const PROCESS: FieldName = FieldName::new("ATOMOS_REALTIME_PROCESS");

/// The field of a grant's entry that says the priority granted.
pub const PRIORITY: FieldName = FieldName::new("ATOMOS_REALTIME_PRIORITY");

/// The field of a grant's entry that says who asked: [`Asker::word`].
pub const ASKER: FieldName = FieldName::new("ATOMOS_REALTIME_ASKER");

/// The journal, shared by the service's threads: an entry is said whole
/// under its lock.
pub(crate) struct Shared<'a>(Mutex<&'a mut (dyn Journal + Send)>);

impl<'a> Shared<'a> {
    /// The journal said to `journal`.
    pub(crate) fn new(journal: &'a mut (dyn Journal + Send)) -> Self {
        Self(Mutex::new(journal))
    }

    /// The journal, under the lock the service's threads share: said to
    /// by the journal's one `say`, or given an entry with fields of its own
    /// by `record`.
    pub(crate) fn locked(&self) -> MutexGuard<'_, &'a mut (dyn Journal + Send)> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Serves on `connection` until the bus closes it, saying every grant and
/// refusal to `journal`; `supervisor` is told the service is ready once the
/// name is the service's, and that it is alive at every half of its
/// watchdog's time ([`notify::Watch`]), by the loop that answers -- which waits on the
/// bus no longer (D-20261224-1434-20). The canary and its watchdog of the
/// grants run beside it on threads of their own for as long, each
/// scheduled as it must be as the service starts, and on duty while a
/// thread is held or grants are refused ([`crate::canary`]).
///
/// # Errors
///
/// [`Error`] where the bus failed, the name is another's, or a thread
/// could not be started.
pub fn serve(
    connection: &mut Connection,
    settings: &Settings<'_>,
    journal: &mut (dyn Journal + Send),
    supervisor: &mut dyn Supervisor,
) -> Result<(), Error> {
    let journal = &Shared::new(journal);
    let guard = &Mutex::new(Guard::new(settings.bounds.threads));
    let duty = &Duty::default();
    let song = &Song::new((settings.clock)());
    let served = std::thread::scope(|scope| {
        // Both threads end however the scope is left.
        let _ending = Ending(duty);
        let (told, outcomes) = mpsc::channel();
        let canary_told = told.clone();
        Builder::new()
            .name("canary".to_owned())
            .spawn_scoped(scope, move || {
                let _ =
                    canary_told.send(settings.scheduler.canary().map_err(Unguarded::Canary).err());
                canary::sing(song, settings.watch.cheep, settings.clock, duty);
            })
            .map_err(Error::Thread)?;
        Builder::new()
            .name("watchdog".to_owned())
            .spawn_scoped(scope, move || {
                let _ = told.send(
                    settings
                        .scheduler
                        .watchdog()
                        .map_err(Unguarded::Watchdog)
                        .err(),
                );
                canary::watch(
                    (settings.scheduler, settings.clock),
                    song,
                    (guard, duty),
                    &settings.watch,
                    journal,
                );
            })
            .map_err(Error::Thread)?;
        // The canary's word before the watchdog's, whichever came first.
        let unguarded = outcomes
            .iter()
            .take(2)
            .flatten()
            .min_by_key(|why| matches!(why, Unguarded::Watchdog(_)));
        serving(
            connection,
            settings,
            (guard, duty),
            unguarded,
            journal,
            supervisor,
        )
    });
    match served {
        // The bus ended, as it does when the machine stops: so does the
        // service, which the bus starts again on the next call.
        Err(Error::Bus(connection::Error::Closed)) => Ok(()),
        served => served,
    }
}

/// [`serve`], a closed bus one of its errors: `guard` shared with the
/// watchdog, `unguarded` why nothing guards the grants, where nothing does.
fn serving(
    connection: &mut Connection,
    settings: &Settings<'_>,
    (guard, duty): (&Mutex<Guard>, &Duty),
    unguarded: Option<Unguarded>,
    journal: &Shared<'_>,
    supervisor: &mut dyn Supervisor,
) -> Result<(), Error> {
    // logind's records watched before anything is judged on them: an ask
    // judged on a record is judged again on every record saved after it.
    let mut records = Records::watched(&settings.roots).map_err(Error::Records)?;
    if connection.request_name(
        const { ReverseDomainName::standard(Standard::FreeDesktop, NAME) },
        DO_NOT_QUEUE,
        settings.patience,
    )? != PRIMARY_OWNER
    {
        return Err(Error::Taken);
    }
    supervisor.tell("READY=1");
    if let Some(why) = unguarded {
        journal.locked().say(
            Priority::Error,
            &REALTIME_UNGUARDED,
            atomos_error::said(&Refusal::Unguarded(why)),
        );
    }
    let mut kept = Kept::new(settings.bounds, (guard, duty), unguarded);
    let object = Object::new(&[&DESCRIBED])?;
    let mut watch = notify::Watch::of(&*supervisor, Instant::now());
    loop {
        // A record saved: what the sound servers kept waiting are judged
        // again on it, before any call that came with it. A call is
        // answered; a signal, or nothing within the hour, is passed over,
        // and the service waits on.
        // A record saved, or saves lost: every ask kept judged again. A
        // caller's connection gone: its asks kept let go. A call is
        // answered; any other message, or nothing within the hour or the
        // next beat, is passed over, and the service waits on.
        let now = Instant::now();
        let longest = watch
            .until(supervisor, now, None)
            .map_or(IDLE, |beat| beat.saturating_duration_since(now).min(IDLE));
        let (watched, called) = woken(connection, &records, longest).map_err(Error::Wait)?;
        // The watch's first act after the wait: watched again where
        // something came after a rest, resting where a whole beat brought
        // nothing (`notify::Watch::woken`, REQ-OBSERVE-392).
        let due = watched || called;
        watch.woken(supervisor, Instant::now(), due);
        // The message that came is read before anything is judged again,
        // so that a caller whose connection ended as a record was saved is
        // let go first and granted nothing; a call that came is answered
        // after the judgment, on the newest record. It is read without
        // waiting: the wait saw it come, and a call of `Peer`, which the
        // connection answers itself, leaves nothing to wait on for.
        let message = if called {
            connection.receive(Duration::ZERO)?
        } else {
            None
        };
        if let Some(ended) = message.as_ref().and_then(ended_connection) {
            kept.gone(&ended);
        }
        if watched {
            let told = records.told().map_err(Error::Records)?;
            if told.saved {
                again(settings, &mut kept, journal);
            }
            if told.ended {
                return Err(Error::Unwatched);
            }
        }
        if let Some(message) = message.filter(|message| message.kind() == Kind::MethodCall) {
            let answer = answer(connection, settings, &mut kept, &message, journal, &object)?;
            if let Some(answer) = answer {
                connection.send(&answer, settings.patience)?;
            }
        }
        unfollowed(connection, &mut kept, settings.patience);
        // Alive after a turn's work; a wake with nothing due did none, and
        // saying it alive would take back the rest that wake began.
        if due {
            watch.alive(supervisor, Instant::now());
        }
    }
}

/// What the watches of logind's records told since last asked: a record
/// saved, or saves lost; and whether a directory's watch ended.
#[derive(Debug, Default)]
struct Told {
    saved: bool,
    ended: bool,
}

/// logind's directories of the records a judgment reads -- of its sessions
/// and of its persons, under [`Roots`] -- each watched as a directory
/// ([`FileWatch::directory`]), never its files: logind saves a record by
/// writing a file under another name and renaming it over the old one.
/// Whatever logind said on the bus before or after, every change of a name
/// there is told, and the records themselves are the judgment's one word on
/// who is in front (decision 0216, point 4); saves lost to an overflow of
/// the kernel's queue are told as well ([`FileChange::Lost`]).
struct Records(EventLoop<Told>);

impl Records {
    /// The directories of `roots`' records of sessions and of persons,
    /// watched.
    ///
    /// # Errors
    ///
    /// [`FileWatch::directory`]'s, [`atomos_event_loop::Error::Kernel`]
    /// with [`Errno::NOENT`] where a directory is not there.
    fn watched(roots: &Roots) -> Result<Self, atomos_event_loop::Error> {
        let records = EventLoop::new()?;
        for directory in [&roots.sessions, &roots.users] {
            records.handle().insert_source(
                FileWatch::directory(directory)?,
                |change, told: &mut Told| {
                    told.saved = true;
                    told.ended |= change == FileChange::Ended;
                },
            )?;
        }
        Ok(Self(records))
    }

    /// What the watches told since last asked, read without a wait.
    fn told(&mut self) -> Result<Told, atomos_event_loop::Error> {
        let mut told = Told::default();
        self.0.dispatch(Some(Duration::ZERO), &mut told)?;
        Ok(told)
    }
}

/// What the service wakes for, waiting on `connection` and `records` alike
/// for `longest` at most -- [`IDLE`], or less to the watchdog's next beat:
/// whether the records' watches have something
/// to tell, and whether the bus has a message, read already or on its
/// socket. A message read already is waited for no longer, the records
/// still looked at first.
///
/// # Errors
///
/// What the kernel answered to the wait.
#[expect(
    clippy::disallowed_methods,
    reason = "a wait of its own over poll(2), standing when the row came, granted until 04-servingusers4 takes it onto the event loop, by 2027-03-26 (ci/owners.tsv, decision 0149)"
)]
fn woken(
    connection: &Connection,
    records: &Records,
    longest: Duration,
) -> Result<(bool, bool), Errno> {
    let timeout = Timespec::from(if connection.pending() {
        Duration::ZERO
    } else {
        longest
    });
    let mut watched = [
        PollFd::new(&records.0, PollFlags::IN),
        PollFd::new(connection, PollFlags::IN),
    ];
    atomos_syscall::event::poll(&mut watched, Some(&timeout))?;
    let [saved, called] = watched.map(|watched| !watched.revents().is_empty());
    Ok((saved, called || connection.pending()))
}

/// The unique name whose connection to the bus ended, where `message` is
/// the bus's word of it: `NameOwnerChanged` from the bus itself, which no
/// other sender can pass as, its new owner none.
fn ended_connection(message: &Message) -> Option<String> {
    let text = |index| match message.argument(index) {
        Some(atomos_dbus::message::Argument::Text(text)) => Some(text.to_owned()),
        _ => None,
    };
    let from_the_bus = message.sender().is_some_and(|sender| sender == BUS.word());
    let member = message.member().map(ToString::to_string);
    (from_the_bus
        && member.as_deref() == Some("NameOwnerChanged")
        && text(2).as_deref() == Some(""))
    .then(|| text(0))
    .flatten()
}

/// The bus's rule for its word that `sender`'s connection changed owner --
/// ended, for a unique name.
fn owner_changed(sender: &str) -> Option<MatchRule> {
    MatchRule::new()
        .kind(Kind::Signal)
        .sender(BUS.word())
        .and_then(|rule| rule.interface(BUS.word()))
        .and_then(|rule| rule.member("NameOwnerChanged"))
        .and_then(|rule| rule.argument(0, sender))
        .ok()
}

/// `sender`'s connection followed, its asks kept on while it stands: the
/// bus asked for its word that the connection ended, and then whether it
/// stands still -- an ask whose caller went before is let go, as is one
/// whose connection the bus would not follow.
fn followed(connection: &mut Connection, kept: &mut Kept<'_>, sender: &str, patience: Duration) {
    if kept.following.contains(sender) {
        return;
    }
    let follows =
        owner_changed(sender).is_some_and(|rule| connection.add_match(&rule, patience).is_ok());
    if follows {
        kept.following.insert(sender.to_owned());
    }
    if !follows || !matches!(connection.name_owner(sender, patience), Ok(Some(_))) {
        kept.gone(sender);
    }
}

/// The callers whose asks are no longer kept, no longer followed: their
/// rules taken back from the bus, whatever it answers.
fn unfollowed(connection: &mut Connection, kept: &mut Kept<'_>, patience: Duration) {
    for sender in kept.unfollowed() {
        if let Some(rule) = owner_changed(&sender) {
            let _ = connection.remove_match(&rule, patience);
        }
    }
}

/// What the sound servers kept waiting asked for, judged again as logind
/// saved a record ([`Records`]): each granted and said, as a call would be,
/// where its person is now at a seat's screen; kept on where they are still
/// not; and said and let go where it is refused for any other reason, its
/// process gone among them.
fn again(settings: &Settings<'_>, kept: &mut Kept<'_>, journal: &Shared<'_>) {
    if kept.waiting.is_empty() {
        return;
    }
    for waiting in std::mem::take(&mut kept.waiting) {
        let (process, decided) =
            decided_of(settings, kept, &waiting.pidfd, waiting.uid, waiting.request);
        if unseated(&decided) {
            kept.waiting.push(waiting);
        } else {
            let _ = told(journal, waiting.uid, process, waiting.request, decided);
        }
    }
}

/// A call's error: its name and its text.
type Refused = (ReverseDomainName, String);

/// What the service keeps from one call to the next.
#[derive(Debug)]
struct Kept<'a> {
    /// Each user's calls within their window.
    rate: Rate,
    /// The calls whose caller the bus could not tell, counted as one.
    untold: Rate<()>,
    /// The threads each user holds at realtime, shared with the watchdog.
    guard: &'a Mutex<Guard>,
    /// When the canary and its watchdog are on duty: from a grant held on.
    duty: &'a Duty,
    /// Why nothing guards the grants, where nothing does.
    unguarded: Option<Unguarded>,
    /// The asks of the sound servers refused as their person is at no
    /// seat's screen, judged again when logind saves a record.
    waiting: Vec<Waiting>,
    /// The most asks kept waiting for one person: as many threads as their
    /// sound server holds at realtime.
    most_waiting: usize,
    /// The most asks kept waiting at once ([`Bounds::kept`]).
    bound: usize,
    /// The callers whose connections the bus follows for the service, as
    /// asks of theirs are kept.
    following: BTreeSet<String>,
}

/// An ask of a person's sound server, refused as the person is at no seat's
/// screen, kept to be judged again: the person's user, the caller's
/// connection by its unique name, the caller's pidfd as the bus handed it,
/// and what it asked.
#[derive(Debug)]
struct Waiting {
    uid: u32,
    sender: String,
    pidfd: OwnedFd,
    request: Asked,
}

impl<'a> Kept<'a> {
    /// Nothing kept yet, held to `bounds`.
    const fn new(
        bounds: Bounds,
        (guard, duty): (&'a Mutex<Guard>, &'a Duty),
        unguarded: Option<Unguarded>,
    ) -> Self {
        Self {
            rate: Rate::new(bounds.calls, bounds.window),
            untold: Rate::new(bounds.calls, bounds.window),
            guard,
            duty,
            unguarded,
            waiting: Vec::new(),
            most_waiting: bounds.threads.sound_server,
            bound: bounds.kept,
            following: BTreeSet::new(),
        }
    }

    /// `waiting`, an ask refused as its person is at no seat's screen, kept
    /// to be judged again: in the place of an ask for the same thread kept
    /// before, and, past [`Kept::most_waiting`] asks of the person's, in the
    /// place of their oldest -- the most threads the sound server is granted
    /// is the most it waits for; not kept at all where [`Kept::bound`]
    /// asks of others wait already. Whether it is kept.
    fn wait(&mut self, waiting: Waiting) -> bool {
        let (uid, thread) = (waiting.uid, waiting.request.thread);
        self.waiting
            .retain(|kept| kept.uid != uid || kept.request.thread != thread);
        if self.waiting.len() >= self.bound {
            return false;
        }
        self.waiting.push(waiting);
        let theirs = self.waiting.iter().filter(|kept| kept.uid == uid).count();
        if theirs > self.most_waiting
            && let Some(oldest) = self.waiting.iter().position(|kept| kept.uid == uid)
        {
            self.waiting.remove(oldest);
        }
        true
    }

    /// Where [`Kept::bound`] asks wait already, before a new ask is refused
    /// for it: each kept caller's connection asked about once, `stands`
    /// telling whether the bus still has it (`None` where the bus did not
    /// answer), and the asks of those it has not let go. So a word of a
    /// connection's end the bus lost ([`ended_connection`]) keeps no ask
    /// past the next one the bound would refuse; a caller the bus did not
    /// answer for stays kept. Nothing is asked below the bound.
    fn standing(&mut self, mut stands: impl FnMut(&str) -> Option<bool>) {
        if self.waiting.len() < self.bound {
            return;
        }
        let askers: BTreeSet<String> = self
            .waiting
            .iter()
            .map(|kept| kept.sender.clone())
            .collect();
        for asker in askers {
            if stands(&asker) == Some(false) {
                self.gone(&asker);
            }
        }
    }

    /// The asks of the caller whose connection is `sender`, let go: it is
    /// gone.
    fn gone(&mut self, sender: &str) {
        self.waiting.retain(|kept| kept.sender != sender);
    }

    /// The callers followed whose asks are all gone, no longer followed.
    fn unfollowed(&mut self) -> Vec<String> {
        let asking: BTreeSet<&str> = self
            .waiting
            .iter()
            .map(|kept| kept.sender.as_str())
            .collect();
        let (still, done): (BTreeSet<String>, BTreeSet<String>) =
            std::mem::take(&mut self.following)
                .into_iter()
                .partition(|sender| asking.contains(sender.as_str()));
        self.following = still;
        done.into_iter().collect()
    }
}

/// What a call of the interface asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Asking {
    /// Realtime scheduling.
    Realtime,
    /// A raised nice level.
    RaisedNice,
}

/// A call's arguments that do not read, as its error says it.
fn invalid(error: impl std::error::Error) -> Refused {
    (INVALID_ARGS, atomos_error::said(&error))
}

/// The grant as the object's implementation: what its methods ask is
/// judged, and its properties are the grant's bounds.
struct Granting<'a, 'settings, 'kept, 'journal> {
    connection: &'a mut Connection,
    settings: &'a Settings<'settings>,
    kept: &'a mut Kept<'kept>,
    journal: &'a Shared<'journal>,
}

impl Implementation for Granting<'_, '_, '_, '_> {
    fn call(&mut self, _: &'static Interface, method: &'static Method, call: &Message) -> Outcome {
        let asking = if method.name().starts_with("MakeThreadRealtime") {
            Asking::Realtime
        } else {
            Asking::RaisedNice
        };
        let Self {
            connection,
            settings,
            kept,
            journal,
        } = self;
        match judged(connection, settings, kept, call, asking, journal) {
            Ok(body) => Outcome::Returned(body),
            Err((name, text)) => Outcome::Failed(Failure::new(name, text)),
        }
    }

    fn refused(
        &mut self,
        _: &'static Interface,
        _: &'static Method,
        call: &Message,
        refusal: &served::Refusal,
    ) {
        let Self {
            connection,
            settings,
            kept,
            journal,
        } = self;
        refused_by_the_description(connection, settings, kept, call, refusal, journal);
    }

    fn property(&self, _: &'static Interface, property: &'static Property) -> Value {
        // Both bounds are far within the signed types the interface says
        // them in: 20 and 200000.
        match property.name() {
            "MaxRealtimePriority" => Value::Int32(MOST_PRIORITY.cast_signed()),
            "MinNiceLevel" => Value::Int32(MIN_NICE_LEVEL),
            _ => Value::Int64(MOST_REALTIME_TIME.cast_signed()),
        }
    }
}

/// The answer to `call`: by the object's description ([`served`]) at the
/// service's path, its methods judged; refused as to no object elsewhere.
fn answer(
    connection: &mut Connection,
    settings: &Settings<'_>,
    kept: &mut Kept<'_>,
    call: &Message,
    journal: &Shared<'_>,
    object: &Object,
) -> Result<Option<Message>, Error> {
    if call.path().is_none_or(|path| *path != PATH) {
        return Ok(served::answer_unserved(&[], call)?);
    }
    let mut granting = Granting {
        connection,
        settings,
        kept,
        journal,
    };
    Ok(served::answer(object, &[], call, &mut granting)?.reply)
}

/// What a `MakeThreadRealtime` call asks: the process it names, if it
/// does, the thread and the priority.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Asked {
    /// The process the call names: `None` for the caller's own.
    pub process: Option<u64>,
    /// The thread.
    pub thread: u64,
    /// The priority.
    pub priority: u32,
}

/// What `call`, of `MakeThreadRealtime`'s form or of its `WithPID` form,
/// asks: its body decoded.
///
/// # Errors
///
/// [`INVALID_ARGS`] for a body that breaks the wire's rules, or is of
/// neither form -- which the interface's description refuses before.
fn asked(call: &Message) -> Result<Asked, Refused> {
    match call.body().map_err(invalid)? {
        [Value::Uint64(thread), Value::Uint32(priority)] => Ok(Asked {
            process: None,
            thread: *thread,
            priority: *priority,
        }),
        [
            Value::Uint64(process),
            Value::Uint64(thread),
            Value::Uint32(priority),
        ] => Ok(Asked {
            process: Some(*process),
            thread: *thread,
            priority: *priority,
        }),
        _ => Err((
            INVALID_ARGS,
            "the call's arguments are of neither form, (tu) nor (ttu)".to_owned(),
        )),
    }
}

/// The answer to a call of the interface's methods, `asking` for what it
/// asks, said to `journal` whatever it is: who called, as the bus says,
/// held to the rate; then what is asked.
fn judged(
    connection: &mut Connection,
    settings: &Settings<'_>,
    kept: &mut Kept<'_>,
    call: &Message,
    asking: Asking,
    journal: &Shared<'_>,
) -> Result<Vec<Value>, Refused> {
    let (uid, pidfd, sender) = caller(connection, settings, kept, call, journal)?;
    if asking == Asking::RaisedNice {
        let why = "a raised nice level is not granted: realtime scheduling alone is";
        said_refused(journal, uid, &format!("refused user {uid}: {why}"));
        return Err((ACCESS_DENIED, why.to_owned()));
    }
    let request = asked(call).inspect_err(|(_, why)| {
        said_refused(
            journal,
            uid,
            &format!("refused realtime scheduling to user {uid}: {why}"),
        );
    })?;
    realtime(
        connection,
        settings,
        kept,
        (uid, pidfd, sender),
        request,
        journal,
    )
}

/// A call the interface's description refused -- its arguments of
/// neither form --, `refusal` its answer: its caller judged and held to
/// the rate as every call of the interface's is, and the refusal said to
/// `journal`.
fn refused_by_the_description(
    connection: &mut Connection,
    settings: &Settings<'_>,
    kept: &mut Kept<'_>,
    call: &Message,
    refusal: &served::Refusal,
    journal: &Shared<'_>,
) {
    // A caller refused before is said where it was.
    if let Ok((uid, _, _)) = caller(connection, settings, kept, call, journal) {
        said_refused(
            journal,
            uid,
            &format!(
                "refused realtime scheduling to user {uid}: {}",
                refusal.text()
            ),
        );
    }
}

/// `text`, a refusal of user `uid`'s call, said to `journal`.
#[track_caller]
fn said_refused(journal: &Shared<'_>, uid: u32, text: &str) {
    crate::journal::refused(
        &mut **journal.locked(),
        None,
        &[Field::new(USER, &uid)],
        text,
    );
}

/// Who made `call`, as the bus says, held to the rate: its user and its
/// process; refused, and said to `journal`, where the bus cannot tell or
/// the user asked too often.
fn caller(
    connection: &mut Connection,
    settings: &Settings<'_>,
    kept: &mut Kept<'_>,
    call: &Message,
    journal: &Shared<'_>,
) -> Result<(u32, OwnedFd, String), Refused> {
    let (uid, pidfd, sender) = match credentials(connection, call, settings.patience) {
        Ok(told) => told,
        Err(untold) => {
            let why = atomos_error::said(&untold);
            match kept.untold.admit((), Instant::now()) {
                Admission::Admitted => crate::journal::refused(
                    &mut **journal.locked(),
                    None,
                    &[],
                    &format!("refused a caller the bus could not tell: {why}"),
                ),
                Admission::Refused => crate::journal::calls_limited(
                    &mut **journal.locked(),
                    &[],
                    &format!(
                        "refused callers the bus could not tell more than {} times within {} \
                         s: not said again until the window ends",
                        settings.bounds.calls,
                        settings.bounds.window.as_secs()
                    ),
                ),
                Admission::RefusedAgain => {}
            }
            return Err((ACCESS_DENIED, why));
        }
    };
    match kept.rate.admit(uid, Instant::now()) {
        Admission::Admitted => Ok((uid, pidfd, sender)),
        admission => {
            let why = format!(
                "user {uid} asked more than {} times within {} s",
                settings.bounds.calls,
                settings.bounds.window.as_secs()
            );
            if admission == Admission::Refused {
                crate::journal::calls_limited(
                    &mut **journal.locked(),
                    &[Field::new(USER, &uid)],
                    &format!("refused realtime scheduling until the window ends: {why}"),
                );
            }
            Err((ACCESS_DENIED, why))
        }
    }
}

/// The answer to `MakeThreadRealtime` and its `WithPID` form, `request`,
/// of `uid`'s caller `pidfd`, said to `journal` whatever it is: a sound
/// server's refused as its person is at no seat's screen kept waiting
/// ([`Kept::wait`]), to be judged again on the next record logind saves --
/// one it saves while this ask is judged among them, its save told after.
fn realtime(
    connection: &mut Connection,
    settings: &Settings<'_>,
    kept: &mut Kept<'_>,
    (uid, pidfd, sender): (u32, OwnedFd, String),
    request: Asked,
    journal: &Shared<'_>,
) -> Result<Vec<Value>, Refused> {
    let (process, decided) = decided_of(settings, kept, &pidfd, uid, request);
    let waits = unseated(&decided);
    let answered = told(journal, uid, process, request, decided);
    if waits {
        kept.standing(|asker| {
            connection
                .name_owner(asker, settings.patience)
                .ok()
                .map(|owner| owner.is_some())
        });
        if kept.wait(Waiting {
            uid,
            sender: sender.clone(),
            pidfd,
            request,
        }) {
            followed(connection, kept, &sender, settings.patience);
        }
    }
    answered
}

/// The process `pidfd` names, and what is decided of `request` of `uid`'s
/// caller there ([`decide`]): nothing where it names none.
fn decided_of(
    settings: &Settings<'_>,
    kept: &Kept<'_>,
    pidfd: &OwnedFd,
    uid: u32,
    request: Asked,
) -> (Result<u32, Refusal>, Result<Asker, Refusal>) {
    let process = process_of(pidfd);
    let decided = process
        .as_ref()
        .map_err(|_| Refusal::Unnamed)
        .and_then(|process| decide(settings, kept, pidfd, *process, uid, request));
    (process, decided)
}

/// Whether `decided` refuses a sound server as its person is at no seat's
/// screen: an ask kept waiting ([`Kept::wait`]).
const fn unseated(decided: &Result<Asker, Refusal>) -> bool {
    matches!(
        decided,
        Err(Refusal::Caller(caller::Refusal::Unseated { .. }))
    )
}

/// What was `decided` of `request` of `uid`'s caller, process `process`
/// where the bus's descriptor names one, said to `journal`: the grant, or
/// the refusal and why.
fn told(
    journal: &Shared<'_>,
    uid: u32,
    process: Result<u32, Refusal>,
    request: Asked,
    decided: Result<Asker, Refusal>,
) -> Result<Vec<Value>, Refused> {
    let named = process.as_ref().ok().copied();
    let decided = process.and_then(|process| decided.map(|asker| (process, asker)));
    // The process where the bus's descriptor names one.
    let mut fields = vec![Field::new(USER, &uid), Field::new(THREAD, &request.thread)];
    fields.extend(named.map(|process| Field::new(PROCESS, &process)));
    match decided {
        Ok((process, asker)) => {
            fields.extend([
                Field::new(PRIORITY, &request.priority),
                Field::new(ASKER, &Technical(asker.word())),
            ]);
            journal.locked().record(
                &Entry::new(
                    Priority::Info,
                    &REALTIME_GRANTED,
                    &format!(
                        "granted SCHED_RR at priority {} to thread {} of process {process}, {} of \
                     user {uid}",
                        request.priority,
                        request.thread,
                        asker.who()
                    ),
                )
                .with(&fields),
            );
            Ok(Vec::new())
        }
        Err(why) => {
            let own = refused_as(&why);
            let why = atomos_error::said(&why);
            crate::journal::refused(
                &mut **journal.locked(),
                own,
                &fields,
                &format!(
                    "refused realtime scheduling to thread {} of user {uid}: {why}",
                    request.thread
                ),
            );
            Err((ACCESS_DENIED, why))
        }
    }
}

/// The message of its own a refusal is said as: a caller that may not ask,
/// the compositor or sound server of a session not at a seat's screen;
/// none for any other refusal, said as a refusal.
fn refused_as(why: &Refusal) -> Option<&'static atomos_catalogue::Entry> {
    match why {
        Refusal::Caller(caller::Refusal::Neither { .. } | caller::Refusal::NotLeader { .. }) => {
            Some(&REALTIME_CALLER_NOT_ENTITLED)
        }
        Refusal::Caller(caller::Refusal::Unseated { .. } | caller::Refusal::Behind { .. }) => {
            Some(&REALTIME_CALLER_AWAY)
        }
        _ => None,
    }
}

/// Why a call is not granted.
#[derive(Debug, thiserror::Error)]
enum Refusal {
    /// The caller's pidfd names no process.
    #[error("the bus's descriptor of the caller names no process")]
    Unnamed,
    /// The caller may not ask.
    #[error(transparent)]
    Caller(#[from] caller::Refusal),
    /// The thread is not granted.
    #[error(transparent)]
    Grant(#[from] grant::Refusal),
    /// A priority above the caller's bound.
    #[error("{who} is granted priority {most} at most, not {asked}")]
    Above {
        /// Who asks.
        who: String,
        /// Its bound.
        most: u32,
        /// The priority asked for.
        asked: u32,
    },
    /// The caller holds as many threads as it may.
    #[error("{who} of user {uid} holds {most} threads at realtime already")]
    Full {
        /// Who asks.
        who: String,
        /// Its user.
        uid: u32,
        /// The most it holds.
        most: usize,
    },
    /// The canary or its watchdog could not be scheduled as they must be.
    #[error("no thread is granted while nothing guards against starvation")]
    Unguarded(#[from] Unguarded),
    /// The canary went unheard, every thread granted was demoted, and
    /// grants are refused for a while.
    #[error(
        "realtime scheduling is refused for {left} s more: {unheard}, and every thread granted \
         was demoted",
        unheard = crate::canary::UNHEARD_WORDS
    )]
    Starved {
        /// The seconds left, rounded up.
        left: u64,
    },
}

/// The process `pidfd` names, as its `fdinfo` says.
fn process_of(pidfd: &OwnedFd) -> Result<u32, Refusal> {
    let path = format!("/proc/self/fdinfo/{}", pidfd.as_raw_fd());
    std::fs::read_to_string(path)
        .ok()
        .and_then(|text| atomos_peer::fdinfo::read(&text).ok())
        .ok_or(Refusal::Unnamed)
}

/// The grant `request` of the caller `pidfd`, process `process` of `uid`:
/// who asks, within its bound; whether anything guards the grants and
/// none are refused; the threads it holds, then the thread, held once
/// granted and the canary put on duty -- all of it holding the lock the
/// watchdog demotes under.
fn decide(
    settings: &Settings<'_>,
    kept: &Kept<'_>,
    pidfd: &OwnedFd,
    process: u32,
    uid: u32,
    request: Asked,
) -> Result<Asker, Refusal> {
    let priority = grant::bounded(request.priority)?;
    let thread = grant::thread_of(request.thread)?;
    if let Some(named) = request.process
        && named != u64::from(process)
    {
        return Err(grant::Refusal::AnotherProcess {
            named,
            caller: process,
        }
        .into());
    }
    let asker = caller::asker(pidfd, process, uid, &settings.roots)?;
    if priority > asker.most_priority() {
        return Err(Refusal::Above {
            who: asker.who(),
            most: asker.most_priority(),
            asked: priority,
        });
    }
    kept.unguarded.map_or(Ok(()), Err)?;
    let mut guard = canary::locked(kept.guard);
    let left = guard.refusing((settings.clock)());
    left.map_or(Ok(()), |left| {
        Err(Refusal::Starved {
            left: left.as_secs() + u64::from(left.subsec_nanos() > 0),
        })
    })?;
    let held = guard.of(&asker);
    let number = thread.as_raw_nonzero().get().cast_unsigned();
    held.admits(uid, number).map_err(|full| Refusal::Full {
        who: asker.who(),
        uid,
        most: full.most,
    })?;
    let caller = Caller { pidfd, process };
    let named = grant::grant(
        &settings.proc,
        settings.scheduler,
        &caller,
        thread,
        priority,
    )?;
    held.keep(uid, number, named);
    // Held: the canary and its watchdog watch from now on, put on duty
    // under the lock their watchdog takes them off it under, and rung once
    // that lock is let go -- the canary's own lock is never waited for
    // while the watchdog may wait for the guard's.
    let begun = kept.duty.begin();
    drop(guard);
    if begun {
        kept.duty.ring();
    }
    Ok(asker)
}

/// Why the bus could not tell who sent a call.
#[derive(Debug, thiserror::Error)]
enum Untold {
    /// The call names no sender, as no call through a bus does.
    #[error("the call names no sender")]
    NoSender,
    /// The bus did not say who the sender is: it could not be asked,
    /// refused, or handed no descriptor of the caller's process.
    #[error("the bus did not say who called")]
    Asked(#[from] connection::Error),
}

/// The user and the pidfd of the process that sent `call`, as the bus
/// says them ([`Connection::credentials`]), and the sender's unique name: a
/// bus that hands no pidfd is refused, as a number read from it could name
/// another process by the time it is used.
fn credentials(
    connection: &mut Connection,
    call: &Message,
    patience: Duration,
) -> Result<(u32, OwnedFd, String), Untold> {
    let sender = sender(call)?;
    let told = connection.credentials(&sender, patience)?;
    Ok((told.uid, told.process, sender))
}

/// The sender `call` names, whom the bus is asked about.
fn sender(call: &Message) -> Result<String, Untold> {
    call.sender()
        .map(ToString::to_string)
        .ok_or(Untold::NoSender)
}

#[cfg(test)]
mod tests {
    use atomos_dbus::description::Object;
    use atomos_dbus::message::Message;

    use super::{DESCRIBED, INVALID_ARGS, PATH, Untold, asked, sender};

    /// `call` as a message read off the wire, its body cut short by four
    /// bytes: a body that breaks the wire's rules, which a bus would not
    /// pass on.
    fn cut_short(call: &Message) -> Message {
        let mut bytes = call.encode(std::num::NonZeroU32::MIN).expect("encoded");
        let length = u32::from_le_bytes(bytes[4..8].try_into().expect("four bytes"));
        bytes[4..8].copy_from_slice(&(length - 4).to_le_bytes());
        bytes.truncate(bytes.len() - 4);
        Message::read(&bytes).expect("read, its body checked only when it is asked")
    }

    #[test]
    fn arguments_that_break_the_wire_s_rules_or_neither_form_are_refused_as_invalid() {
        let realtime = Message::method_call(PATH, "MakeThreadRealtime")
            .and_then(|call| call.with_body(vec![7_u64.into(), 3_u32.into()]))
            .expect("a call");
        let refused = asked(&cut_short(&realtime)).expect_err("refused");
        assert_eq!(refused.0, INVALID_ARGS);
        assert!(!refused.1.is_empty(), "{refused:?}");
        // Neither form: what the description refuses before it is asked.
        let other = Message::method_call(PATH, "MakeThreadRealtime")
            .and_then(|call| call.with_body(vec!["7".into()]))
            .expect("a call");
        assert_eq!(
            asked(&other),
            Err((
                INVALID_ARGS,
                "the call's arguments are of neither form, (tu) nor (ttu)".to_owned()
            ))
        );
    }

    /// Verifies: REQ-BUS-163. Technique: example. Oracle: specification --
    /// the interface as RealtimeKit's own introspection data writes it.
    #[test]
    fn the_interface_is_described_as_realtimekit_writes_it() {
        let object = Object::new(&[&DESCRIBED]).expect("described");
        let own = &object.document()[object
            .document()
            .find("<interface name=\"org.freedesktop.RealtimeKit1\">")
            .expect("described")..];
        assert_eq!(
            own,
            "<interface name=\"org.freedesktop.RealtimeKit1\">
  <method name=\"MakeThreadRealtime\">
   <arg name=\"thread\" type=\"t\" direction=\"in\"/>
   <arg name=\"priority\" type=\"u\" direction=\"in\"/>
  </method>
  <method name=\"MakeThreadRealtimeWithPID\">
   <arg name=\"process\" type=\"t\" direction=\"in\"/>
   <arg name=\"thread\" type=\"t\" direction=\"in\"/>
   <arg name=\"priority\" type=\"u\" direction=\"in\"/>
  </method>
  <method name=\"MakeThreadHighPriority\">
   <arg name=\"thread\" type=\"t\" direction=\"in\"/>
   <arg name=\"priority\" type=\"i\" direction=\"in\"/>
  </method>
  <method name=\"MakeThreadHighPriorityWithPID\">
   <arg name=\"process\" type=\"t\" direction=\"in\"/>
   <arg name=\"thread\" type=\"t\" direction=\"in\"/>
   <arg name=\"priority\" type=\"i\" direction=\"in\"/>
  </method>
  <property name=\"MaxRealtimePriority\" type=\"i\" access=\"read\"/>
  <property name=\"MinNiceLevel\" type=\"i\" access=\"read\"/>
  <property name=\"RTTimeUSecMax\" type=\"x\" access=\"read\"/>
 </interface>
</node>
"
        );
    }

    /// An ask of `sender`'s for `thread`, as a kept one is, of a user of
    /// the thread's own: each person keeps no more than their sound server
    /// is granted threads, and the bound here is every person's together.
    fn waiting(sender: &str, thread: u32) -> super::Waiting {
        super::Waiting {
            uid: 1000 + thread,
            sender: sender.to_owned(),
            pidfd: std::fs::File::open("/dev/null").expect("opened").into(),
            request: super::Asked {
                process: None,
                thread: u64::from(thread),
                priority: 20,
            },
        }
    }

    #[test]
    fn at_the_bound_a_caller_the_bus_lost_is_let_go_before_an_ask_is_refused() {
        // Requirement (the coordinator, 2026-12-31 01:3x, on the block
        // sessionunits): a word of a connection's end the bus lost keeps no
        // ask that lasts -- at the bound, before a new ask is refused, each
        // kept caller is asked about once, and the asks of one gone are let
        // go; one the bus did not answer for stays. Below the bound nothing
        // is asked. Technique: boundary and decision table (stands, gone,
        // unanswered). Oracle: the callers asked about and the asks kept.
        use std::sync::Mutex;

        let guard = Mutex::new(crate::canary::Guard::new(super::Threads::default()));
        let duty = crate::canary::Duty::default();
        let bounds = super::Bounds {
            kept: 3,
            ..super::Bounds::default()
        };
        let mut kept = super::Kept::new(bounds, (&guard, &duty), None);
        let mut asked = Vec::new();
        assert!(kept.wait(waiting(":1.1", 1)));
        assert!(kept.wait(waiting(":1.2", 2)));
        kept.standing(|asker| {
            asked.push(asker.to_owned());
            Some(false)
        });
        assert!(asked.is_empty(), "asked below the bound: {asked:?}");
        assert!(kept.wait(waiting(":1.3", 3)));
        // Full: refused as it was, until the callers are asked about.
        assert!(!kept.wait(waiting(":1.4", 4)));
        kept.standing(|asker| {
            asked.push(asker.to_owned());
            match asker {
                ":1.1" => Some(true),
                ":1.2" => Some(false),
                _ => None,
            }
        });
        assert_eq!(asked, [":1.1", ":1.2", ":1.3"]);
        let senders = |kept: &super::Kept<'_>| -> Vec<String> {
            kept.waiting.iter().map(|ask| ask.sender.clone()).collect()
        };
        assert_eq!(senders(&kept), [":1.1", ":1.3"]);
        assert!(kept.wait(waiting(":1.4", 4)), "kept in the place let go");
        assert_eq!(senders(&kept), [":1.1", ":1.3", ":1.4"]);
    }

    #[test]
    fn a_call_through_no_bus_names_no_sender_to_ask_about() {
        let call = Message::method_call("/", "Ask").expect("a call");
        assert!(matches!(sender(&call), Err(Untold::NoSender)));
        assert_eq!(
            atomos_error::said(&Untold::NoSender),
            "the call names no sender"
        );
        let sent = call.with_sender(":1.7").expect("a sender");
        assert_eq!(sender(&sent).expect("named"), ":1.7");
    }

    #[test]
    fn why_the_bus_could_not_tell_or_an_answer_not_be_made_is_said() {
        let malformed = Message::method_call("no path", "Ask").expect_err("refused");
        let read = atomos_error::said(&malformed);
        assert_eq!(
            atomos_error::said(&super::Error::from(malformed)),
            format!("an answer could not be made: {read}")
        );
        assert_eq!(
            atomos_error::said(&super::Error::Thread(std::io::Error::other("none left"))),
            "the canary's or the watchdog's thread could not be started: none left"
        );
        assert_eq!(
            atomos_error::said(&Untold::from(atomos_dbus::connection::Error::Closed)),
            format!(
                "the bus did not say who called: {}",
                atomos_error::said(&atomos_dbus::connection::Error::Closed)
            )
        );
    }
}
