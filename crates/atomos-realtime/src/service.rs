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
//!   for and the `RLIMIT_RTTIME` it sets first; `Peer.Ping`; and
//!   `Introspectable.Introspect`.
//!
//! Every grant and every refusal of the interface's methods is said in the
//! journal, with the thread, the process, the user and why, each user's
//! held to [`crate::rate`]'s limit, and those of callers the bus cannot
//! tell all together. One thread answers every call in the order it came;
//! the canary and its watchdog run on two more, on duty while a thread is
//! held or grants are refused, and otherwise waiting with no timer.
//!
//! **What a call costs** is bounded by what it is before it is read: a
//! call's body is decoded only for the arguments the method takes, and
//! read in place for the names a property call gives, so that a call of
//! the bus's largest size costs that size and no more; and what an error
//! repeats of a call is cut to [`QUOTED`] characters.

use std::os::fd::{AsRawFd as _, OwnedFd};
use std::path::PathBuf;
use std::sync::{Mutex, MutexGuard, PoisonError, mpsc};
use std::thread::Builder;
use std::time::{Duration, Instant};

use atomos_dbus::connection::{self, Connection};
use atomos_dbus::message::{Argument, Flags, Kind, Message};
use atomos_dbus::signature::Type;
use atomos_dbus::value::{Array, Value};
use atomos_journal::entry::{Entry, FieldName};
use atomos_journal::message::realtime::{
    REALTIME_CALLER_AWAY, REALTIME_CALLER_NOT_ENTITLED, REALTIME_CALLS_LIMITED, REALTIME_GRANTED,
    REALTIME_REFUSED, REALTIME_UNGUARDED,
};
use atomos_journal::{Journal, Priority};
use atomos_namespace::{ReverseDomainName, Standard};
use atomos_peer::Roots;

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
pub const INTERFACE: &str = "org.freedesktop.RealtimeKit1";

/// Every peer's interface.
const PEER: &str = "org.freedesktop.DBus.Peer";

/// The interface an object says itself by.
const INTROSPECTABLE: &str = "org.freedesktop.DBus.Introspectable";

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

/// The errors a refusal is said as.
const ACCESS_DENIED: &str = "org.freedesktop.DBus.Error.AccessDenied";
const INVALID_ARGS: &str = "org.freedesktop.DBus.Error.InvalidArgs";
const UNKNOWN_METHOD: &str = "org.freedesktop.DBus.Error.UnknownMethod";
const UNKNOWN_PROPERTY: &str = "org.freedesktop.DBus.Error.UnknownProperty";
const READ_ONLY: &str = "org.freedesktop.DBus.Error.PropertyReadOnly";

/// The characters of a caller's text an error repeats at most.
pub const QUOTED: usize = 64;

/// `RequestName`'s flag that refuses to queue behind an owner.
const DO_NOT_QUEUE: u32 = 4;

/// `RequestName`'s answer of the primary owner.
const PRIMARY_OWNER: u32 = 1;

/// The interface, as `Introspect` says it.
const DESCRIBED: &str = r#"<node>
 <interface name="org.freedesktop.RealtimeKit1">
  <method name="MakeThreadRealtime">
   <arg name="thread" type="t" direction="in"/>
   <arg name="priority" type="u" direction="in"/>
  </method>
  <method name="MakeThreadRealtimeWithPID">
   <arg name="process" type="t" direction="in"/>
   <arg name="thread" type="t" direction="in"/>
   <arg name="priority" type="u" direction="in"/>
  </method>
  <method name="MakeThreadHighPriority">
   <arg name="thread" type="t" direction="in"/>
   <arg name="priority" type="i" direction="in"/>
  </method>
  <method name="MakeThreadHighPriorityWithPID">
   <arg name="process" type="t" direction="in"/>
   <arg name="thread" type="t" direction="in"/>
   <arg name="priority" type="i" direction="in"/>
  </method>
  <property name="MaxRealtimePriority" type="i" access="read"/>
  <property name="MinNiceLevel" type="i" access="read"/>
  <property name="RTTimeUSecMax" type="x" access="read"/>
 </interface>
 <interface name="org.freedesktop.DBus.Properties">
  <method name="Get">
   <arg name="interface" type="s" direction="in"/>
   <arg name="name" type="s" direction="in"/>
   <arg name="value" type="v" direction="out"/>
  </method>
  <method name="GetAll">
   <arg name="interface" type="s" direction="in"/>
   <arg name="properties" type="a{sv}" direction="out"/>
  </method>
 </interface>
 <interface name="org.freedesktop.DBus.Introspectable">
  <method name="Introspect">
   <arg name="xml" type="s" direction="out"/>
  </method>
 </interface>
 <interface name="org.freedesktop.DBus.Peer">
  <method name="Ping"/>
 </interface>
</node>
"#;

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
    /// The canary's or the watchdog's thread could not be started.
    #[error("the canary's or the watchdog's thread could not be started")]
    Thread(#[source] std::io::Error),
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
}

impl Default for Bounds {
    /// RealtimeKit's [`crate::rate::MOST`] calls in [`crate::rate::WINDOW`];
    /// the threads each asker uses ([`Threads::default`]).
    fn default() -> Self {
        Self {
            calls: crate::rate::MOST,
            window: crate::rate::WINDOW,
            threads: Threads::default(),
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
/// refusal to `journal`; `ready` is told once the name is the service's.
/// The canary and its watchdog run beside it on threads of their own for
/// as long, each scheduled as it must be as the service starts, and on
/// duty while a thread is held or grants are refused ([`crate::canary`]).
///
/// # Errors
///
/// [`Error`] where the bus failed, the name is another's, or a thread
/// could not be started.
pub fn serve(
    connection: &mut Connection,
    settings: &Settings<'_>,
    journal: &mut (dyn Journal + Send),
    ready: impl FnOnce(),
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
            ready,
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
    ready: impl FnOnce(),
) -> Result<(), Error> {
    if connection.request_name(
        const { ReverseDomainName::standard(Standard::FreeDesktop, NAME) },
        DO_NOT_QUEUE,
        settings.patience,
    )? != PRIMARY_OWNER
    {
        return Err(Error::Taken);
    }
    ready();
    if let Some(why) = unguarded {
        journal.locked().say(
            Priority::Error,
            &REALTIME_UNGUARDED,
            atomos_error::said(&Refusal::Unguarded(why)),
        );
    }
    let mut kept = Kept::new(settings.bounds, (guard, duty), unguarded);
    loop {
        // A call is answered; a signal, or nothing within the hour, is
        // passed over, and the service waits on.
        let message = connection.receive(Duration::from_secs(3600))?;
        if let Some(call) = message.filter(|message| message.kind() == Kind::MethodCall) {
            let answer = answer(connection, settings, &mut kept, &call, journal)?;
            if !call.flags().contains(Flags::NO_REPLY_EXPECTED) {
                connection.send(&answer, settings.patience)?;
            }
        }
    }
}

/// A call's error: its name and its text.
type Refused = (&'static str, String);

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
        }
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

impl Asking {
    /// What the method `member` of the interface asks for, where it is one
    /// of its methods.
    fn of(member: &str) -> Option<Self> {
        match member {
            "MakeThreadRealtime" | "MakeThreadRealtimeWithPID" => Some(Self::Realtime),
            "MakeThreadHighPriority" | "MakeThreadHighPriorityWithPID" => Some(Self::RaisedNice),
            _ => None,
        }
    }
}

/// A call's arguments that do not read, as its error says it.
fn invalid(error: impl std::error::Error) -> Refused {
    (INVALID_ARGS, atomos_error::said(&error))
}

/// The answer to `call`.
fn answer(
    connection: &mut Connection,
    settings: &Settings<'_>,
    kept: &mut Kept<'_>,
    call: &Message,
    journal: &Shared<'_>,
) -> Result<Message, Error> {
    let on_path = call.path().is_some_and(|path| *path == PATH);
    let interface = call.interface().map(ToString::to_string);
    let member = call.member().map_or_default(ToString::to_string);
    let of = |name: &str| {
        interface
            .as_deref()
            .is_none_or(|interface| interface == name)
    };
    let signature = call.signature().to_string();
    let asking = Asking::of(&member).filter(|_| on_path && of(INTERFACE));
    let answered = match (member.as_str(), asking) {
        (_, Some(asking)) => judged(connection, settings, kept, call, asking, journal),
        ("Ping", None) if interface.as_deref() == Some(PEER) => Ok(Vec::new()),
        ("Introspect", None) if on_path && of(INTROSPECTABLE) => Ok(vec![DESCRIBED.into()]),
        ("Get", None) if on_path && of(connection::PROPERTIES) => property(call, &signature),
        ("GetAll", None) if on_path && of(connection::PROPERTIES) => {
            every_property(call, &signature)
        }
        ("Set", None) if on_path && of(connection::PROPERTIES) => Err((
            READ_ONLY,
            "the service's properties are read alone".to_owned(),
        )),
        _ => Err((
            UNKNOWN_METHOD,
            format!("there is no method {} here", quoted(&member)),
        )),
    };
    Ok(match answered {
        Ok(body) => Message::method_return(call)?.with_body(body)?,
        Err((name, text)) => Message::error(call, name, &text)?,
    })
}

/// `text` as an error repeats it: its first [`QUOTED`] characters, quoted.
fn quoted(text: &str) -> String {
    format!("{:?}", text.chars().take(QUOTED).collect::<String>())
}

/// The service's properties, by name.
fn properties() -> [(&'static str, Value); 3] {
    [
        // Both bounds are far within the signed types the interface says
        // them in: 20 and 200000.
        (
            "MaxRealtimePriority",
            Value::Int32(MOST_PRIORITY.cast_signed()),
        ),
        ("MinNiceLevel", Value::Int32(MIN_NICE_LEVEL)),
        (
            "RTTimeUSecMax",
            Value::Int64(MOST_REALTIME_TIME.cast_signed()),
        ),
    ]
}

/// The strings a call's body holds, where its signature is `signature`
/// and says them alone: read where they are, not decoded.
fn strings<'a>(
    call: &'a Message,
    signature: &str,
    expected: &str,
) -> Result<Vec<&'a str>, Refused> {
    if signature != expected {
        return Err((
            INVALID_ARGS,
            format!(
                "the call's arguments are {}, not ({expected})",
                quoted(&format!("({signature})"))
            ),
        ));
    }
    Ok((0..expected.len())
        .filter_map(|index| match call.argument(index) {
            Some(Argument::Text(text)) => Some(text),
            _ => None,
        })
        .collect())
}

/// The answer to `Properties.Get`.
fn property(call: &Message, signature: &str) -> Result<Vec<Value>, Refused> {
    let asked = strings(call, signature, "ss")?;
    let [interface, name] = asked.as_slice() else {
        return Err((INVALID_ARGS, "two names are asked for".to_owned()));
    };
    properties()
        .into_iter()
        .find(|(known, _)| *interface == INTERFACE && known == name)
        .map(|(_, value)| vec![Value::Variant(Box::new(value))])
        .ok_or_else(|| {
            (
                UNKNOWN_PROPERTY,
                format!(
                    "there is no property {} of {} here",
                    quoted(name),
                    quoted(interface)
                ),
            )
        })
}

/// The answer to `Properties.GetAll`.
fn every_property(call: &Message, signature: &str) -> Result<Vec<Value>, Refused> {
    let asked = strings(call, signature, "s")?;
    let entries = if asked.as_slice() == [INTERFACE] {
        properties()
            .into_iter()
            .map(|(name, value)| (Value::from(name), Value::Variant(Box::new(value))))
            .collect()
    } else {
        Vec::new()
    };
    let dictionary = Array::dictionary(Type::String, Type::Variant, entries).map_err(invalid)?;
    Ok(vec![Value::Array(dictionary)])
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

/// What `call`, its arguments of `signature`, asks: its body decoded only
/// where `signature` is one of the method's.
///
/// # Errors
///
/// [`INVALID_ARGS`] for arguments of neither form.
fn asked(call: &Message, signature: &str) -> Result<Asked, Refused> {
    let body = match signature {
        "tu" | "ttu" => call.body().map_err(invalid)?,
        _ => &[],
    };
    match (signature, body) {
        ("tu", [Value::Uint64(thread), Value::Uint32(priority)]) => Ok(Asked {
            process: None,
            thread: *thread,
            priority: *priority,
        }),
        (
            "ttu",
            [
                Value::Uint64(process),
                Value::Uint64(thread),
                Value::Uint32(priority),
            ],
        ) => Ok(Asked {
            process: Some(*process),
            thread: *thread,
            priority: *priority,
        }),
        _ => Err((
            INVALID_ARGS,
            format!(
                "the call's arguments are {}, not (tu) or (ttu)",
                quoted(&format!("({signature})"))
            ),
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
    let (uid, pidfd) = match credentials(connection, call, settings.patience) {
        Ok(told) => told,
        Err(untold) => {
            let why = atomos_error::said(&untold);
            match kept.untold.admit((), Instant::now()) {
                Admission::Admitted => journal.locked().say(
                    Priority::Notice,
                    &REALTIME_REFUSED,
                    format_args!("refused a caller the bus could not tell: {why}"),
                ),
                Admission::Refused => journal.locked().say(
                    Priority::Notice,
                    &REALTIME_CALLS_LIMITED,
                    format_args!(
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
    let user = uid.to_string();
    match kept.rate.admit(uid, Instant::now()) {
        Admission::Admitted => {}
        admission => {
            let why = format!(
                "user {uid} asked more than {} times within {} s",
                settings.bounds.calls,
                settings.bounds.window.as_secs()
            );
            if admission == Admission::Refused {
                journal.locked().record(
                    &Entry::new(
                        Priority::Notice,
                        &REALTIME_CALLS_LIMITED,
                        &format!("refused realtime scheduling until the window ends: {why}"),
                    )
                    .with(&[(USER, user.as_str())]),
                );
            }
            return Err((ACCESS_DENIED, why));
        }
    }
    if asking == Asking::RaisedNice {
        let why = "a raised nice level is not granted: realtime scheduling alone is";
        journal.locked().record(
            &Entry::new(
                Priority::Notice,
                &REALTIME_REFUSED,
                &format!("refused user {uid}: {why}"),
            )
            .with(&[(USER, user.as_str())]),
        );
        return Err((ACCESS_DENIED, why.to_owned()));
    }
    let request = asked(call, call.signature().as_ref()).inspect_err(|(_, why)| {
        journal.locked().record(
            &Entry::new(
                Priority::Notice,
                &REALTIME_REFUSED,
                &format!("refused realtime scheduling to user {uid}: {why}"),
            )
            .with(&[(USER, user.as_str())]),
        );
    })?;
    realtime(settings, kept, uid, &pidfd, request, journal)
}

/// The answer to `MakeThreadRealtime` and its `WithPID` form, `request`,
/// of `uid`'s caller `pidfd`, said to `journal` whatever it is.
fn realtime(
    settings: &Settings<'_>,
    kept: &Kept<'_>,
    uid: u32,
    pidfd: &OwnedFd,
    request: Asked,
    journal: &Shared<'_>,
) -> Result<Vec<Value>, Refused> {
    let process = process_of(pidfd);
    let named = process.as_ref().ok().map(u32::to_string);
    let decided = process.and_then(|process| {
        decide(settings, kept, pidfd, process, uid, request).map(|asker| (process, asker))
    });
    let (user, thread, priority) = (
        uid.to_string(),
        request.thread.to_string(),
        request.priority.to_string(),
    );
    // The process where the bus's descriptor names one.
    let mut fields = vec![(USER, user.as_str()), (THREAD, thread.as_str())];
    fields.extend(named.as_deref().map(|process| (PROCESS, process)));
    match decided {
        Ok((process, asker)) => {
            fields.extend([(PRIORITY, priority.as_str()), (ASKER, asker.word())]);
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
            let message = refused_as(&why);
            let why = atomos_error::said(&why);
            journal.locked().record(
                &Entry::new(
                    Priority::Notice,
                    message,
                    &format!(
                        "refused realtime scheduling to thread {} of user {uid}: {why}",
                        request.thread
                    ),
                )
                .with(&fields),
            );
            Err((ACCESS_DENIED, why))
        }
    }
}

/// The message a refusal is said as: a caller that may not ask, the
/// compositor or sound server of a session not at a seat's screen, or any
/// other refusal.
fn refused_as(why: &Refusal) -> &'static atomos_journal::message::Message {
    match why {
        Refusal::Caller(caller::Refusal::Neither { .. } | caller::Refusal::NotLeader { .. }) => {
            &REALTIME_CALLER_NOT_ENTITLED
        }
        Refusal::Caller(caller::Refusal::Unseated { .. } | caller::Refusal::Behind { .. }) => {
            &REALTIME_CALLER_AWAY
        }
        _ => &REALTIME_REFUSED,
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
        "realtime scheduling is refused for {left} s more: the canary went unheard, and every \
         thread granted was demoted"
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
    /// The bus could not be asked.
    #[error("the bus could not be asked who called")]
    Asked(#[from] connection::Error),
    /// A message to or from the bus does not read.
    #[error("the bus's message does not read")]
    Message(#[from] atomos_dbus::message::Error),
    /// The bus's answer holds no user, or no descriptor of the process.
    #[error("the bus handed no user or no descriptor of the caller's process")]
    Unhanded,
}

/// The user and the pidfd of the process that sent `call`, as the bus
/// says them (`GetConnectionCredentials`): a bus that hands no pidfd is
/// refused, as a number read from it could name another process by the
/// time it is used.
fn credentials(
    connection: &mut Connection,
    call: &Message,
    patience: Duration,
) -> Result<(u32, OwnedFd), Untold> {
    let answer = connection.call(&asking_who(call)?, patience)?;
    told(answer)
}

/// The call that asks the bus who sent `call`.
fn asking_who(call: &Message) -> Result<Message, Untold> {
    let sender = call.sender().ok_or(Untold::NoSender)?;
    Ok(
        Message::method_call(connection::BUS_PATH, "GetConnectionCredentials")?
            .with_interface(connection::BUS)?
            .with_destination(connection::BUS)?
            .with_body(vec![sender.to_string().into()])?,
    )
}

/// The user and the pidfd the bus's `answer` to [`asking_who`] says.
fn told(mut answer: Message) -> Result<(u32, OwnedFd), Untold> {
    let (uid, index) = {
        let credentials = answer.body()?.first().and_then(Value::array);
        let read = |name: &str| {
            credentials
                .and_then(|told| told.entry(name))
                .and_then(Value::variant)
        };
        (
            read("UnixUserID").and_then(Value::uint32),
            read("ProcessFD").and_then(Value::unix_fd),
        )
    };
    let (Some(uid), Some(index)) = (uid, index.and_then(|index| usize::try_from(index).ok()))
    else {
        return Err(Untold::Unhanded);
    };
    let pidfd = answer
        .take_fds()
        .into_iter()
        .nth(index)
        .ok_or(Untold::Unhanded)?;
    Ok((uid, pidfd))
}

#[cfg(test)]
mod tests {
    use std::os::fd::OwnedFd;

    use atomos_dbus::message::Message;
    use atomos_dbus::signature::Type;
    use atomos_dbus::value::{Array, Value};

    use super::{INTERFACE, INVALID_ARGS, PATH, Untold, asked, asking_who, property, told};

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
    fn arguments_that_break_the_wire_s_rules_are_refused_as_invalid() {
        let get = Message::method_call(PATH, "Get")
            .and_then(|call| call.with_body(vec![INTERFACE.into(), "MaxRealtimePriority".into()]))
            .expect("a call");
        assert_eq!(
            property(&cut_short(&get), "ss"),
            Err((INVALID_ARGS, "two names are asked for".to_owned()))
        );
        let realtime = Message::method_call(PATH, "MakeThreadRealtime")
            .and_then(|call| call.with_body(vec![7_u64.into(), 3_u32.into()]))
            .expect("a call");
        let refused = asked(&cut_short(&realtime), "tu").expect_err("refused");
        assert_eq!(refused.0, INVALID_ARGS);
        assert!(!refused.1.is_empty(), "{refused:?}");
    }

    /// The bus's answer of `entries`, `fds` handed with it.
    fn answer(entries: Vec<(&str, Value)>, fds: Vec<OwnedFd>) -> Message {
        let entries = entries
            .into_iter()
            .map(|(name, value)| (Value::from(name), Value::Variant(Box::new(value))))
            .collect();
        Message::method_call("/", "Answer")
            .and_then(|answer| {
                answer.with_body(vec![Value::Array(
                    Array::dictionary(Type::String, Type::Variant, entries).expect("a dictionary"),
                )])
            })
            .expect("an answer")
            .with_fds(fds)
    }

    /// A descriptor to hand, of any file.
    fn descriptor() -> OwnedFd {
        std::fs::File::open("/dev/null").expect("a file").into()
    }

    #[test]
    fn a_call_through_no_bus_names_no_sender_to_ask_about() {
        let call = Message::method_call("/", "Ask").expect("a call");
        assert!(matches!(asking_who(&call), Err(Untold::NoSender)));
        assert_eq!(
            atomos_error::said(&Untold::NoSender),
            "the call names no sender"
        );
        let sent = call.with_sender(":1.7").expect("a sender");
        let asked = asking_who(&sent).expect("asked");
        assert_eq!(asked.body().ok(), Some(&[Value::from(":1.7")][..]));
    }

    #[test]
    fn why_the_bus_could_not_tell_or_an_answer_not_be_made_is_said() {
        let malformed = Message::method_call("no path", "Ask").expect_err("refused");
        let read = atomos_error::said(&malformed);
        assert_eq!(
            atomos_error::said(&Untold::from(malformed.clone())),
            format!("the bus's message does not read: {read}")
        );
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
                "the bus could not be asked who called: {}",
                atomos_error::said(&atomos_dbus::connection::Error::Closed)
            )
        );
    }

    #[test]
    fn the_user_and_the_process_are_read_from_what_the_bus_hands() {
        let (uid, _) = told(answer(
            vec![
                ("UnixUserID", Value::Uint32(1000)),
                ("ProcessFD", Value::UnixFd(0)),
            ],
            vec![descriptor()],
        ))
        .expect("told");
        assert_eq!(uid, 1000);
        // No user, no descriptor, or an index past those handed: untold.
        for (entries, fds) in [
            (vec![("ProcessFD", Value::UnixFd(0))], vec![descriptor()]),
            (vec![("UnixUserID", Value::Uint32(1000))], vec![]),
            (
                vec![
                    ("UnixUserID", Value::Uint32(1000)),
                    ("ProcessFD", Value::UnixFd(1)),
                ],
                vec![descriptor()],
            ),
        ] {
            let untold = told(answer(entries, fds)).expect_err("untold");
            assert_eq!(
                atomos_error::said(&untold),
                "the bus handed no user or no descriptor of the caller's process"
            );
        }
    }
}
