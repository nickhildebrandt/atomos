// SPDX-License-Identifier: GPL-3.0-or-later

//! The session's start (roadmap M0.203): what the compositor does once it
//! serves, as its session's display server, the counterpart of its end
//! ([`crate::ending`]). It asks the person's service manager, on the
//! session's bus, to start the session's target that its command line
//! names (`StartUnit`, mode `replace`) -- the desktop's
//! `atomos-desktop.target`, which binds `graphical-session.target` and so
//! starts the session's infrastructure, never an app -- as its end asks
//! the manager to stop the graphical session. One program starts and ends
//! the person's graphical session, each by its own word to the manager,
//! and nothing watches a file for it.
//!
//! A file watched for was the start before: a path unit of the person's
//! manager that waited for the compositor's socket. It missed the socket of
//! a compositor whose runtime directory was made anew: the manager, which
//! runs as the person, woke at the new directory and could not watch it
//! while it was still root's, before systemd handed it to the person; its
//! watch stayed on `/run`, which hears neither the handover nor the
//! socket, and a second login's apps never started (measurement 0364).
//! The same watch also misses a directory made anew while anything still
//! holds the old one, whose going the kernel tells it only then.
//!
//! - **Asked once its first frame is on every monitor.** The socket is
//!   bound and said, systemd told the compositor is ready -- which starts
//!   the shell's parts, ordered after it --; then, once every monitor on
//!   has presented the compositor's first frame after the mode set
//!   ([`Session::once_shown`]), the start is asked on a thread of its own,
//!   so that the loop serves its first clients while the bus answers. What
//!   it starts connects to a compositor that serves and shows its handover
//!   frame: when the session's target still started every app, a dozen of
//!   them started together took the processors from that frame while a
//!   mode set had left the screen black, and kept it black 650 ms on a
//!   loaded machine of two processors (2026-12-25). With no monitor on, or
//!   the session away from the front, it is asked at once; a monitor gone
//!   before it presented is waited for no longer, one that joins later
//!   delays nothing, and a compositor started again in a session asks in
//!   the same order.
//! - **The manager waited for, never polled.** The bus's word that the
//!   manager holds its name (`NameOwnerChanged`) is listened for before
//!   the manager is first asked for, so that its coming is never missed
//!   between a question and the wait; where nobody holds the name -- the
//!   manager not yet on the bus at boot, or gone from it with the call in
//!   flight, as between its two runs of a re-execution -- that it waits is
//!   said, and the start is asked once the manager came, within
//!   [`MANAGER_COMES`]. A start asked of a session already started (its
//!   target still active: the compositor before this one killed without
//!   ending it) starts nothing twice: what the target holds that runs is
//!   left as it is. An app is none of it: the target wants no app, and one
//!   that lost its display with the compositor before stays closed until
//!   it is opened again (rulebook R22.63).
//! - **Before the end** ([`Interlock`]): the session's end closes the
//!   start before it asks the manager to stop the graphical session; a
//!   start in flight is answered first, and none is asked after, so that a
//!   logout right after the compositor served never meets a start asked
//!   behind it.
//! - **Said.** That the session starts, or why it could not be asked, at
//!   error: then no app of it starts, and the compositor serves on, for
//!   the person can still reach a console. A start the manager refused is
//!   not asked again: the manager said why, and its word is said.
//!
//! Only the session's display server asks it: the compositor that holds
//! its seat through logind ([`Session::is_display_server`]). One started
//! headless in a terminal of a person's session and told her session's bus
//! does not own her graphical session, and starts nothing of it
//! ([`NESTED`]). A kiosk names no session's target: its program is its own
//! unit's.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use atomos_dbus::connection::{
    self, BUS, BUS_PATH, Connection, NAME_HAS_NO_OWNER, NO_REPLY, REPLY_TIMEOUT, SERVICE_UNKNOWN,
};
use atomos_dbus::matching::{self, MatchRule};
use atomos_dbus::message::{self, Kind, Message};
use atomos_journal::Priority;

use crate::ending::{MANAGER_INTERFACE, MANAGER_PATH};
use crate::interfaces::callers::MANAGER;
use crate::session::{Screen, Session};

/// The longest the start waits for the person's service manager to come
/// onto the session's bus: systemd's own bound on a unit's start
/// (`DefaultTimeoutStartSec=`, 90 s), the person's manager's among them.
pub const MANAGER_COMES: Duration = Duration::from_secs(90);

/// What a compositor that is not its session's display server says as it
/// serves: the bus it was told is the session's of the person it runs in,
/// whose graphical session is not its own to start.
pub const NESTED: &str = "not the session's display server, nested in it: the person's \
                          graphical session is not started by it";

/// Why the session's start could not be asked.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The bus failed, or the manager refused.
    #[error("the session's bus failed")]
    Bus(#[from] connection::Error),
    /// The call could not be made.
    #[error("the call could not be made")]
    Message(#[from] message::Error),
    /// The rule that follows the manager's name could not be made.
    #[error("the rule that follows the manager's name could not be made")]
    Rule(#[from] matching::Error),
    /// The manager did not come onto the bus within `bound`, the wait's.
    #[error(
        "the person's service manager did not come onto the session's bus within {} s",
        .bound.as_secs_f64()
    )]
    NoManager {
        /// The longest the start waited for the manager.
        bound: Duration,
    },
}

/// How a start ended that was not refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Started {
    /// The manager answered the start with its job.
    Asked,
    /// The session's end closed the start before it was asked.
    Closed,
}

/// The session's start and its end, interlocked: the end closes it
/// ([`Interlock::close`]) before it asks the manager to stop the graphical
/// session, waiting for a start in flight to be answered; no start is
/// asked once it is closed.
#[derive(Debug, Clone, Default)]
pub struct Interlock(Arc<Mutex<bool>>);

impl Interlock {
    /// An interlock not yet closed.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Closes the start: once a start in flight was answered, and for good.
    pub fn close(&self) {
        *self.held() = true;
    }

    /// `ask` run, the end held off while it runs, where the start is not
    /// closed; `None` where it is.
    fn unless_closed<T>(&self, ask: impl FnOnce() -> T) -> Option<T> {
        let closed = self.held();
        (!*closed).then(ask)
    }

    /// The lock, whatever a thread that held it before ended in: a bool
    /// has no state a panic could leave half written.
    fn held(&self) -> MutexGuard<'_, bool> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// `StartUnit` of `target`, the job replacing any other of the unit's: a
/// session's start wins over the end of the session before it.
///
/// # Errors
///
/// [`message::Error`] where the call cannot be made, `target` breaking a
/// string's rules.
pub fn start_call(target: &str) -> Result<Message, message::Error> {
    Message::method_call(MANAGER_PATH, "StartUnit")?
        .with_interface(MANAGER_INTERFACE)?
        .with_destination(MANAGER)?
        .with_body(vec![target.into(), "replace".into()])
}

/// The bus's word that the manager's name changed owner.
///
/// # Errors
///
/// [`matching::Error`] where a name breaks its grammar, which none here
/// does.
fn coming() -> Result<MatchRule, matching::Error> {
    MatchRule::new()
        .kind(Kind::Signal)
        .sender(BUS)?
        .interface(BUS)?
        .member("NameOwnerChanged")?
        .path(BUS_PATH)?
        .argument(0, MANAGER)
}

/// Whether `message` is the bus's word that somebody holds the manager's
/// name now.
fn came(message: &Message) -> bool {
    message.kind() == Kind::Signal
        && message.sender().map(ToString::to_string).as_deref() == Some(BUS)
        && message.member().map(ToString::to_string).as_deref() == Some("NameOwnerChanged")
        && matches!(
            message.body(),
            Ok([name, _, owner]) if name.string() == Some(MANAGER)
                && owner.string().is_some_and(|owner| !owner.is_empty())
        )
}

/// Whether `error` is the bus's word that nobody holds the manager's name,
/// or that its holder left with the call in flight.
fn unheld(error: &connection::Error) -> bool {
    matches!(
        error,
        connection::Error::Refused { name, .. }
            if name == SERVICE_UNKNOWN || name == NAME_HAS_NO_OWNER || name == NO_REPLY
    )
}

/// Asks the person's service manager on the bus at `address` to start
/// `target`, waiting for the manager where nobody holds its name -- from
/// the first time it was found missing, `bound` at the most -- unless
/// `interlock` was closed first; every line said through `say`. Returns
/// once the manager answered, the end closed the start, or the start
/// failed.
pub fn start(
    address: &str,
    target: &str,
    interlock: &Interlock,
    bound: Duration,
    mut say: impl FnMut(Priority, &str),
) {
    match started(address, target, interlock, bound, &mut say) {
        Ok(Started::Asked) => say(
            Priority::Info,
            &format!(
                "the person's graphical session starts: {target} starts in their service manager"
            ),
        ),
        Ok(Started::Closed) => say(
            Priority::Info,
            &format!("the person's graphical session ends before {target} was started"),
        ),
        Err(error) => say(
            Priority::Error,
            &format!(
                "the person's graphical session could not be started, and \
                 none of its services runs: \
                 {target} was not started: {}",
                atomos_error::said(&error)
            ),
        ),
    }
}

/// The start of `target` asked of the manager on the bus at `address`,
/// once it holds its name, within `bound` of the first time it did not,
/// unless `interlock` is closed; the wait said through `say`.
fn started(
    address: &str,
    target: &str,
    interlock: &Interlock,
    bound: Duration,
    say: &mut impl FnMut(Priority, &str),
) -> Result<Started, Error> {
    let mut connection = Connection::open(address, REPLY_TIMEOUT)?;
    connection.add_match(&coming()?, REPLY_TIMEOUT)?;
    let call = start_call(target)?;
    let mut waiting: Option<Instant> = None;
    loop {
        if connection.name_owner(MANAGER, REPLY_TIMEOUT)?.is_some() {
            match interlock.unless_closed(|| connection.call(&call, REPLY_TIMEOUT)) {
                None => return Ok(Started::Closed),
                Some(Ok(_job)) => return Ok(Started::Asked),
                // Gone between the question and the answer: waited for again.
                Some(Err(error)) if unheld(&error) => {}
                Some(Err(error)) => return Err(error.into()),
            }
        }
        let since = *waiting.get_or_insert_with(|| {
            say(
                Priority::Notice,
                &format!(
                    "the person's service manager is not on the session's bus: {target} starts \
                     once it is"
                ),
            );
            Instant::now()
        });
        // Until the bus says the name is held: any other message, and the
        // name's release, are passed over, and the bound is counted from
        // the wait's start, whatever came meanwhile.
        loop {
            let left = bound.saturating_sub(since.elapsed());
            if left.is_zero() {
                return Err(Error::NoManager { bound });
            }
            if connection.receive(left)?.is_some_and(|said| came(&said)) {
                break;
            }
        }
    }
}

/// Asks, as the session's start, the person's service manager on the bus at
/// `address` to start `target`, once every monitor has shown the
/// compositor's first frame ([`Session::once_shown`]), on a thread of its
/// own, unless `interlock` is closed first, waiting for the manager
/// [`MANAGER_COMES`] at the most, where `session` is its session's display
/// server; says [`NESTED`] where it is not. Every line said through `say`.
pub fn begin<S: Screen>(
    session: &mut Session<S>,
    (address, target): (String, String),
    interlock: Interlock,
    mut say: impl FnMut(Priority, &str) + Clone + Send + 'static,
) {
    if !session.is_display_server() {
        say(Priority::Info, NESTED);
        return;
    }
    session.once_shown(move || {
        let asking = say.clone();
        spawned(
            std::thread::Builder::new()
                .name(String::from("starting"))
                .spawn(move || start(&address, &target, &interlock, MANAGER_COMES, asking)),
            say,
        );
    });
}

/// Says that the session's start was not asked where its `thread` could
/// not be started: none of its services runs, and the compositor serves
/// on.
fn spawned(
    thread: Result<std::thread::JoinHandle<()>, std::io::Error>,
    mut say: impl FnMut(Priority, &str),
) {
    if let Err(error) = thread {
        say(
            Priority::Error,
            &format!(
                "the person's graphical session could not be started, and \
                 none of its services runs: \
                 its start could not be asked on a thread of its own: {}",
                atomos_error::said(&error)
            ),
        );
    }
}

#[cfg(test)]
mod tests {
    use atomos_dbus::connection;
    use atomos_dbus::message::Message;
    use atomos_journal::Priority;

    use super::{Interlock, MANAGER, came, coming, spawned, start_call, unheld};

    #[test]
    fn the_call_starts_the_session_s_target_in_the_person_s_manager() {
        let call = start_call("atomos-desktop.target").expect("a call");
        assert_eq!(
            call.path().map(ToString::to_string).as_deref(),
            Some("/org/freedesktop/systemd1")
        );
        assert_eq!(
            call.interface().map(ToString::to_string).as_deref(),
            Some("org.freedesktop.systemd1.Manager")
        );
        assert_eq!(
            call.member().map(ToString::to_string).as_deref(),
            Some("StartUnit")
        );
        assert_eq!(
            call.destination().map(ToString::to_string).as_deref(),
            Some(MANAGER)
        );
        assert_eq!(
            call.body().expect("its body"),
            ["atomos-desktop.target".into(), "replace".into()]
        );
    }

    /// The bus's `NameOwnerChanged` of `name`, from `sender`, to `owner`.
    fn owner_changed(sender: &str, name: &str, owner: &str) -> Message {
        Message::signal(
            "/org/freedesktop/DBus",
            "org.freedesktop.DBus",
            "NameOwnerChanged",
        )
        .and_then(|signal| signal.with_sender(sender))
        .and_then(|signal| signal.with_body(vec![name.into(), "".into(), owner.into()]))
        .expect("a signal")
    }

    #[test]
    fn the_manager_came_where_the_bus_says_its_name_is_held() {
        let rule = coming().expect("a rule");
        let held = owner_changed("org.freedesktop.DBus", MANAGER, ":1.7");
        assert!(came(&held));
        assert!(rule.matches(&held));
        // Its release, another name, or a sender that is not the bus: not
        // its coming.
        assert!(!came(&owner_changed("org.freedesktop.DBus", MANAGER, "")));
        assert!(!came(&owner_changed(
            "org.freedesktop.DBus",
            "org.example.Other",
            ":1.7"
        )));
        assert!(!came(&owner_changed(":1.9", MANAGER, ":1.7")));
        assert!(!came(&start_call("a.target").expect("a call")));
    }

    #[test]
    fn nobody_holds_the_name_where_the_bus_refuses_it_so() {
        let refused = |name: &str| connection::Error::Refused {
            name: name.to_owned(),
            text: String::from("nobody"),
        };
        assert!(unheld(&refused(
            "org.freedesktop.DBus.Error.ServiceUnknown"
        )));
        assert!(unheld(&refused("org.freedesktop.DBus.Error.NoReply")));
        assert!(unheld(&refused(
            "org.freedesktop.DBus.Error.NameHasNoOwner"
        )));
        assert!(!unheld(&refused("org.freedesktop.systemd1.NoSuchUnit")));
        assert!(!unheld(&connection::Error::Closed));
    }

    #[test]
    fn a_start_whose_thread_could_not_be_started_is_said() {
        let mut said = Vec::new();
        spawned(
            Err(std::io::Error::from_raw_os_error(11)),
            |priority, line: &str| said.push((priority, line.to_owned())),
        );
        assert_eq!(said.len(), 1, "{said:?}");
        assert_eq!(said[0].0, Priority::Error);
        assert!(
            said[0].1.starts_with(
                "the person's graphical session could not be started, and \
                 none of its services runs: \
                 its start could not be asked on a thread of its own: "
            ),
            "{said:?}"
        );
        // A thread started says nothing here: its start says what it asked.
        let mut quiet = Vec::new();
        spawned(
            std::thread::Builder::new().spawn(|| ()),
            |priority, line: &str| quiet.push((priority, line.to_owned())),
        );
        assert_eq!(quiet, Vec::<(Priority, String)>::new());
    }

    #[test]
    fn a_closed_interlock_asks_nothing_and_an_open_one_runs_the_question() {
        let interlock = Interlock::new();
        assert_eq!(interlock.unless_closed(|| 7), Some(7));
        let end = interlock.clone();
        end.close();
        assert_eq!(interlock.unless_closed(|| 7), None);
    }
}
