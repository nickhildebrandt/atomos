// SPDX-License-Identifier: GPL-3.0-or-later

//! The session's end (roadmap M0.200): what the compositor does between
//! being asked to stop -- the person logged out, or the machine shuts down,
//! a path no test measures yet -- and giving its screen back. The shell's
//! components are no clients it waits for: each a unit of its own, bound to
//! the compositor's, they are stopped by systemd once the compositor told
//! it that it stops (`STOPPING=1`), its content concealed -- before the
//! apps, where nothing of either shows, and not after them, as
//! gnome-shell ends last (roadmap M0.209): a part stopped later would read
//! its display's end inside its own stop. That holds where the session
//! ends by itself, as at a logout; where the compositor's unit is stopped
//! by a job -- the machine shutting down, a `systemctl stop` -- systemd
//! stops the parts first, as they are ordered after it, before the
//! compositor is asked to stop at all, and the bar leaves the screen before
//! it is concealed. systemd reads `STOPPING=1` before the compositor's end:
//! its manager dispatches notifications before `SIGCHLD`. The apps are
//! stopped without
//! being asked whether they hold work that writes or is unsaved: decision
//! 0209's inhibitors wait for a session manager (roadmap M0.208).
//!
//! 1. **No client more through the public socket.** It leaves the loop
//!    and its file is removed: an app started again while the graphical
//!    session ends would otherwise connect to a compositor on its way out.
//!    The sandboxes' sockets stay, as their engines own them; an app in a
//!    sandbox is a unit of the graphical session too, and stopped with it.
//! 2. **The person's graphical session ended in their own service
//!    manager**: `graphical-session.target` stopped (`StopUnit`, mode
//!    `replace`), which stops every unit `PartOf=` it -- each app, the
//!    alarm service, the Secret Service -- and the session's target bound
//!    to it, as `systemd.special(7)` has a session end. An app is stopped
//!    by its manager while its compositor still serves it: it ends as a
//!    stopped unit does, not as one whose display vanished, and the next
//!    login's compositor starts it again ([`crate::starting`]). Asked on a
//!    thread of its own, so that the loop goes on serving the clients while
//!    the bus answers, once the session's start is closed
//!    ([`Interlock::close`]): a start in flight answered first, and none
//!    asked after. The manager asked is the holder of systemd's name that
//!    the system's manager names as hers, anchored first
//!    ([`atomos_systemd_client::anchor`], attack-r19-1): a program of the
//!    person's that took the name is refused, said with the anchoring's
//!    word in the entry's field `REFUSAL`, and swallows no end.
//! 3. **The apps waited for**: the loop turns on until the last client
//!    that is no part of the shell's has left ([`Session::app_count`]), or
//!    [`ENDING`] has passed, or the manager refused; a client still
//!    connected then ends with the compositor.
//!
//! Steps 2 and 3 are the session's display server's alone: the compositor
//! that holds its seat through logind
//! ([`Session::is_display_server`]). One started headless in a terminal
//! of a person's session and told her session's bus (`--bus`) does not
//! own her graphical session: it says so ([`NESTED`]) and ends at once, as
//! gnome-session ends a GNOME session and a nested Mutter never does.
//! Without a session's bus -- a headless compositor outside a session --
//! nobody is asked either. The screen is given back afterwards, as the
//! session's values are dropped.

use std::cell::RefCell;
use std::num::NonZeroUsize;
use std::rc::Rc;
use std::time::Duration;

use atomos_dbus::connection::{self, Connection};
use atomos_event_loop::{EventLoop, Received, RegistrationToken};
use atomos_journal::entry::Entry;
use atomos_journal::field::{Field, Technical};
use atomos_journal::message::compositor::{
    COMPOSITOR_CLIENTS_LEFT, COMPOSITOR_CLIENTS_LEFT_CONNECTED, COMPOSITOR_MANAGER_SILENT,
    COMPOSITOR_NESTED, COMPOSITOR_SESSION_END_NOT_ASKED, COMPOSITOR_SESSION_ENDING, REFUSAL,
};
use atomos_journal::{Journal, Priority, Said};
use atomos_systemd_client::anchor;
use atomos_systemd_client::manager::{self, Instance, Mode};

use crate::session::{self, Screen, Session};
use crate::starting::Interlock;
use crate::time::now_us;

/// The target of every graphical session of the person's, which their
/// service manager stops to end one.
pub const TARGET: &str = "graphical-session.target";

/// The longest the session waits for its clients once its graphical
/// session was asked to end: an app stopped by its manager leaves within
/// milliseconds; one that does not leave within this ends with the
/// compositor.
pub const ENDING: Duration = Duration::from_secs(5);

/// The longest opening the connection to the session's bus takes, again
/// the longest opening the one to the system bus takes, again the longest
/// the manager's anchoring takes, and again the longest its answer takes,
/// on their own thread: each bus answers within milliseconds.
pub const ASKING: Duration = Duration::from_secs(1);

/// What a compositor that is not its session's display server says as it
/// ends: the bus it inherited is the session's of the person it runs in,
/// whose graphical session is not its own to end.
pub const NESTED: &str = "not the session's display server, nested in it: the person's \
                          graphical session is left as it is";

atomos_error::error! {
    /// Why the graphical session could not be asked to end.
    #[derive(Debug)]
    pub enum Error {
        /// The session's bus could not be reached.
        #[error("the session's bus could not be reached")]
        Bus(#[from] connection::Error),
        /// The system bus, where the person's manager is anchored, could not
        /// be reached.
        #[error("the system bus could not be reached")]
        System(#[source] connection::Error),
        /// The holder of systemd's name on the session's bus was not anchored
        /// as the person's manager.
        #[error("the person's service manager was not anchored")]
        Unanchored(#[from] anchor::Refusal),
        /// The manager refused, or could not be asked.
        #[error("the person's service manager did not stop {TARGET}")]
        Manager(#[from] atomos_systemd_client::Error),
    }
}

/// What the person's service manager answered, as the loop learns it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Answer {
    /// The graphical session ends.
    Ending,
    /// It does not.
    Refused,
}

/// The manager's answer once it came, with the line that says it and the
/// anchoring's word where it refused: taken by the wait.
type Told = Rc<RefCell<Option<(Answer, Said, Option<&'static str>)>>>;

/// What the wait does next.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Next {
    /// The loop turns on.
    Turn,
    /// The wait is over, the line said where there is one.
    End(Option<Said>),
}

/// Asks the person's service manager on the session's bus at `address`,
/// anchored on the system bus at `system`, to end the graphical session:
/// `StopUnit` of [`TARGET`], the job replacing any other of the unit's.
///
/// # Errors
///
/// [`Error`] where a bus cannot be reached, the manager is not anchored, or
/// it refuses.
pub fn ask((address, system): (&str, &str)) -> Result<(), Error> {
    let mut connection = Connection::open(address, ASKING)?;
    let mut system = Connection::open(system, ASKING).map_err(Error::System)?;
    let manager = anchor::anchored(&mut connection, &mut system, ASKING)?;
    manager::stop_unit(Instance::User(&manager), TARGET, Mode::Replace)?
        .on(&mut connection, ASKING)?;
    Ok(())
}

/// Ends `session`, turned by `event_loop`, as the module says: its
/// `listening` socket removed, its graphical session asked to end through
/// the session's bus at `bus` where there is one, the person's manager
/// anchored on the system bus at `system`, once `start` is closed,
/// and its clients waited for; every entry said through `record`, but the
/// debug detail, which `journal` takes ([`Session::say_said`]).
///
/// # Errors
///
/// When the socket cannot leave the loop, the asking thread cannot be
/// started, or the loop or a frame fails while the clients are waited for.
pub fn end<S: Screen + 'static>(
    session: &mut Session<S>,
    event_loop: &mut EventLoop<Session<S>>,
    listening: RegistrationToken,
    (bus, system, start): (Option<&str>, &str, &Interlock),
    mut record: impl FnMut(&Entry<'_>),
    journal: &mut dyn Journal,
) -> Result<(), session::Error> {
    event_loop.handle().remove(listening)?;
    let Some(address) = bus else {
        return Ok(());
    };
    if !session.is_display_server() {
        record(&Entry::new(Priority::Info, &COMPOSITOR_NESTED, NESTED));
        return Ok(());
    }
    let told = asked(
        event_loop,
        (address.to_owned(), system.to_owned()),
        start.clone(),
    )?;
    let connected = session.app_count();
    let asked_us = now_us()?;
    let mut answer = None;
    loop {
        session.say_said(&mut record, journal);
        if let Some((state, (priority, message, line), word)) = told.borrow_mut().take() {
            let word: Vec<_> = word
                .map(|word| Field::new(REFUSAL, &Technical(word)))
                .into_iter()
                .collect();
            record(&Entry::new(priority, message, &line).with(&word));
            answer = Some(state);
        }
        let waited_us = now_us()?.saturating_sub(asked_us);
        match next(answer, connected, session.app_count(), waited_us) {
            Next::Turn => {
                let rest = ENDING
                    .saturating_sub(Duration::from_micros(u64::try_from(waited_us).unwrap_or(0)));
                session::turn(event_loop, session, rest)?;
            }
            Next::End(line) => {
                if let Some((priority, message, line)) = line {
                    record(&Entry::new(priority, message, &line));
                }
                return Ok(());
            }
        }
    }
}

/// What the wait does next, the manager's `answer` had where it came, the
/// session having had `connected` clients when it was asked to end and
/// `left` now, `waited_us` microseconds on: it ends once the answer came
/// and every client left, saying how long they took, or at once on a
/// refusal, or at [`ENDING`], saying then what it did not wait out.
fn next(answer: Option<Answer>, connected: usize, left: usize, waited_us: i64) -> Next {
    let took = waited_us / 1000;
    if answer.is_some() && left == 0 {
        return Next::End((connected > 0).then(|| {
            (
                Priority::Info,
                &COMPOSITOR_CLIENTS_LEFT,
                format!("its {connected} client(s) left within {took} ms"),
            )
        }));
    }
    if answer == Some(Answer::Refused) {
        return Next::End(None);
    }
    if u128::try_from(waited_us).unwrap_or(0) < ENDING.as_micros() {
        return Next::Turn;
    }
    Next::End(Some(if answer.is_none() {
        (
            Priority::Notice,
            &COMPOSITOR_MANAGER_SILENT,
            format!(
                "the person's service manager did not answer within {} s",
                ENDING.as_secs()
            ),
        )
    } else {
        (
            Priority::Notice,
            &COMPOSITOR_CLIENTS_LEFT_CONNECTED,
            format!(
                "{left} of its {connected} client(s) still connected after {} s end with the \
                 compositor",
                ENDING.as_secs()
            ),
        )
    }))
}

/// Asks, on a thread of its own, the person's service manager on the
/// session's bus at `address`, anchored on the system bus at `system`, to
/// end the graphical session, once `start` is closed; what it answered
/// comes in the loop of `event_loop`, into what this answers.
fn asked<S: Screen + 'static>(
    event_loop: &EventLoop<Session<S>>,
    (address, system): (String, String),
    start: Interlock,
) -> Result<Told, session::Error> {
    let told: Told = Rc::new(RefCell::new(None));
    let kept = Rc::clone(&told);
    // The thread sends its answer, once, into a channel of one; its sender
    // dropped with it, the channel says it closed and its source leaves the
    // loop.
    let (sender, answered) = atomos_event_loop::channel(NonZeroUsize::MIN)?;
    event_loop
        .handle()
        .insert_source(answered, move |received, _: &mut Session<S>| {
            if let Received::Value(asked) = received {
                *kept.borrow_mut() = Some(answered_as(asked));
            }
        })?;
    std::thread::Builder::new()
        .name(String::from("ending"))
        .spawn(move || {
            // The one value of a channel of one is never refused as full;
            // the loop may be gone by then, and nobody is left to tell.
            start.close();
            let _sent = sender.send(ask((&address, &system)));
        })?;
    Ok(told)
}

/// What the manager's answer `asked` means for the wait, the line that
/// says it, and the anchoring's word where it refused.
fn answered_as(asked: Result<(), Error>) -> (Answer, Said, Option<&'static str>) {
    match asked {
        Ok(()) => (
            Answer::Ending,
            (
                Priority::Info,
                &COMPOSITOR_SESSION_ENDING,
                format!(
                    "the person's graphical session ends: {TARGET} stops in their service manager"
                ),
            ),
            None,
        ),
        Err(error) => (
            Answer::Refused,
            (
                Priority::Notice,
                &COMPOSITOR_SESSION_END_NOT_ASKED,
                format!(
                    "the person's graphical session could not be asked to end, and its clients \
                     end with the compositor: {}",
                    atomos_error::said(&error)
                ),
            ),
            match error {
                Error::Unanchored(refusal) => Some(refusal.word()),
                Error::Bus(_) | Error::System(_) | Error::Manager(_) => None,
            },
        ),
    }
}

#[cfg(test)]
mod tests {
    use atomos_dbus::connection;
    use atomos_journal::Priority;
    use atomos_journal::message::compositor::{
        COMPOSITOR_CLIENTS_LEFT, COMPOSITOR_CLIENTS_LEFT_CONNECTED, COMPOSITOR_MANAGER_SILENT,
        COMPOSITOR_SESSION_END_NOT_ASKED, COMPOSITOR_SESSION_ENDING,
    };

    use super::{Answer, ENDING, Error, Next, TARGET, answered_as, next};

    #[test]
    fn an_answer_ends_the_session_or_says_why_it_cannot() {
        let (answer, (priority, message, line), word) = answered_as(Ok(()));
        assert_eq!(word, None);
        assert_eq!(
            (answer, priority, message.name),
            (
                Answer::Ending,
                Priority::Info,
                COMPOSITOR_SESSION_ENDING.name
            )
        );
        // The target it stops.
        assert!(line.contains(TARGET), "{line}");
        let refused = Error::Manager(atomos_systemd_client::Error::from(
            connection::Error::Refused {
                name: String::from("org.freedesktop.DBus.Error.ServiceUnknown"),
                text: String::from("no manager"),
            },
        ));
        let (answer, (priority, message, line), word) = answered_as(Err(refused));
        assert_eq!(word, None);
        assert_eq!(
            (answer, priority, message.name),
            (
                Answer::Refused,
                Priority::Notice,
                COMPOSITOR_SESSION_END_NOT_ASKED.name
            )
        );
        // The refusal, with every cause.
        assert_eq!(
            line,
            "the person's graphical session could not be asked to end, and its clients end with \
             the compositor: the person's service manager did not stop graphical-session.target: \
             the call was refused as org.freedesktop.DBus.Error.ServiceUnknown: no \
             manager"
        );
        let unreached = Error::Bus(connection::Error::Closed);
        assert_eq!(
            answered_as(Err(unreached)).1.2,
            "the person's graphical session could not be asked to end, and its clients end with \
             the compositor: the session's bus could not be reached: the bus closed the connection"
        );
        let unreached = Error::System(connection::Error::Closed);
        assert_eq!(
            answered_as(Err(unreached)).1.2,
            "the person's graphical session could not be asked to end, and its clients end with \
             the compositor: the system bus could not be reached: the bus closed the connection"
        );
        // A program of the person's holding systemd's name: refused, said
        // with the anchoring's word.
        let impostor = Error::Unanchored(atomos_systemd_client::anchor::Refusal::Impostor {
            holder: String::from(":1.32"),
            uid: 1000,
            main: 900,
        });
        let (answer, _, word) = answered_as(Err(impostor));
        assert_eq!((answer, word), (Answer::Refused, Some("impostor")));
    }

    #[test]
    fn the_wait_ends_once_answered_and_every_client_left_or_at_its_bound() {
        let bound = i64::try_from(ENDING.as_micros()).expect("micros");
        // Answered, and every client gone: said, with how many and how
        // long they took.
        let left = |answer, connected, waited_us| match next(Some(answer), connected, 0, waited_us)
        {
            Next::End(Some((priority, message, line))) => Some((priority, message.name, line)),
            Next::End(None) | Next::Turn => None,
        };
        let said = |count: usize, took: i64| {
            Some((
                Priority::Info,
                COMPOSITOR_CLIENTS_LEFT.name,
                format!("its {count} client(s) left within {took} ms"),
            ))
        };
        assert_eq!(left(Answer::Ending, 6, 312_400), said(6, 312));
        // No client to wait for: nothing said.
        assert_eq!(next(Some(Answer::Ending), 0, 0, 10), Next::End(None));
        // A refusal ends the wait, the clients left as they are.
        assert_eq!(next(Some(Answer::Refused), 2, 2, 10), Next::End(None));
        // A refusal, and every client gone of its own: how long they took is
        // said all the same, after the line that said the refusal.
        assert_eq!(left(Answer::Refused, 2, 4_000), said(2, 4));
        // Every client gone, but no answer yet; or an answer, and clients
        // still there: the loop turns on, up to the bound.
        assert_eq!(next(None, 1, 0, 10), Next::Turn);
        assert_eq!(next(Some(Answer::Ending), 3, 1, bound - 1), Next::Turn);
        // At the bound: what was not waited out, by its message, with the
        // clients still there and the bound.
        let Next::End(Some((priority, message, line))) = next(Some(Answer::Ending), 3, 1, bound)
        else {
            panic!("the wait ends at its bound");
        };
        assert_eq!(
            (priority, message.name),
            (Priority::Notice, COMPOSITOR_CLIENTS_LEFT_CONNECTED.name)
        );
        assert!(
            line.starts_with("1 of its 3 ") && line.contains(" 5 s "),
            "{line}"
        );
        let Next::End(Some((priority, message, line))) = next(None, 3, 0, bound) else {
            panic!("the wait ends at its bound");
        };
        assert_eq!(
            (priority, message.name),
            (Priority::Notice, COMPOSITOR_MANAGER_SILENT.name)
        );
        assert!(line.ends_with(" 5 s"), "{line}");
    }
}
