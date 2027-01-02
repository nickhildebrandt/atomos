// SPDX-License-Identifier: Apache-2.0

//! The session manager at work: its two connections -- the person's
//! session bus it serves on, the system bus to logind -- and the one loop
//! that waits on both in `poll(2)` and answers what comes.
//!
//! **Idle means silent** (rulebook R22.5): with nothing asked, it wakes
//! once half systemd's watchdog's time after its last work, to tell systemd
//! that it rests, and not again until something comes; the first act of
//! that wake is to have systemd watch it again
//! ([`atomos_journal::notify::Watch`], REQ-OBSERVE-392). A service stopped
//! while it rests is not found by the watchdog, but by the apps whose calls
//! it leaves unanswered.
//!
//! **An inhibition** asked by an app is held, and forwarded to logind as a
//! `block` inhibitor in the app's name ([`crate::logind`]), whose descriptor
//! the service keeps while the app holds it: given back by `Uninhibit`, or
//! with everything else its connection held where the bus says the
//! connection left (`NameOwnerChanged` to nobody) -- an app's end or crash.
//! An inhibition logind refuses -- polkit's verdict -- is still held for
//! the session's end and said in the journal: the session asks before it
//! ends whatever logind holds.
//!
//! **The session's end** ([`crate::ending`]): where the person is asked,
//! the shell's end-session dialog is opened at the shell's unique name, the
//! call is answered once it is open, and only that unique name's answer is
//! heard; the shell's leaving the bus while it asks, or no answer within
//! the question's time, keeps the session. While it asks, another end is
//! refused. Where the end comes at once, it is asked of logind and its
//! verdict is the call's answer.
//!
//! **The machine's actions** ([`crate::logind::Action`]): whether each may
//! be taken is logind's word, answered as gnome-session main answers it,
//! and a suspend is asked of logind at once. A suspend, power-off or
//! restart is taken only from the shell's top bar ([`crate::caller`]):
//! any other caller is refused with the bus's `AccessDenied`, said in the
//! journal, and logind is not asked. Where logind refuses or does
//! not answer, that is said, and the call is refused with logind's own
//! error, or gnome-session's general one where logind gave none.
//!
//! **Nothing is kept unread** between two waits: each round reads the
//! session bus until nothing is left, then lets go of what came on the
//! system bus meanwhile -- the bus's own word, or an answer of logind's
//! that came after its call gave up waiting, whose inhibitor's descriptor
//! is closed with it, so that logind holds nothing the session does not
//! know of. Nor is anything left unread that a connection read already:
//! a call's answer -- the name's request at the start among them -- may
//! come in the same bytes as the message behind it, which the socket never
//! says again, so the loop does not wait while a connection has one
//! (`Connection::pending`, as atomos-dbus asks of every loop of its own).
//!
//! **What fails, and what it does then.** The session bus, the system bus
//! or the name on the session bus: the service ends, failed -- without them
//! it holds nothing -- and systemd starts it again with the session. An
//! end lets go of every inhibition: an app asks the service it finds at
//! its start, by its name, so its later inhibitions are held again by the
//! service started anew, but none it held before. A call of logind
//! refused, or not answered in time: said, and the call that asked for it
//! is refused with logind's words.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::os::fd::OwnedFd;
use std::time::{Duration, Instant};

use atomos_dbus::address::{self, Bus};
use atomos_dbus::availability::ActionAvailability;
use atomos_dbus::connection::{self, Connection};
use atomos_dbus::matching::{self, MatchRule};
use atomos_dbus::message::{self, Kind, Message};
use atomos_dbus::owner;
use atomos_dbus::value::{Array, Value};
use atomos_error::said;
use atomos_journal::Priority;
use atomos_journal::message::session_manager::{
    SESSION_ACTION_CALLER_REFUSED, SESSION_ACTION_WORD_UNKNOWN, SESSION_END_ALLOWANCE_UNKNOWN,
    SESSION_END_ASKED, SESSION_END_CONFIRMED, SESSION_END_DIALOG_NOT_CLOSED, SESSION_END_MADE,
    SESSION_INHIBITION_HELD, SESSION_INHIBITION_NOT_FORWARDED, SESSION_INHIBITION_REFUSED,
    SESSION_INHIBITION_RELEASED, SESSION_MANAGER_SERVING, SESSION_SUSPEND_MADE,
    SESSION_SUSPEND_NOT_MADE,
};
use atomos_journal::notify::{Supervisor, Watch};
use atomos_session_manager_interface::{Flags, gnome};
use atomos_syscall::event::{PollFd, PollFlags};
use atomos_syscall::time::Timespec;

use crate::caller;
use crate::ending::{self, Answer, Course, End, Mode};
use crate::inhibition::{Held, Inhibition, Limits, logind_what};
use crate::interface::{self, Handled, Objects};
use crate::journal::{end_not_confirmed, end_not_made};
use crate::logind::{self, Action};

/// How long a call on a bus is waited for.
pub const ANSWER: Duration = Duration::from_secs(5);

/// Where the service finds its buses, and whom it serves.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Places {
    /// The system bus's address.
    pub system_bus: String,
    /// The session bus's address.
    pub session_bus: String,
    /// The person the session is.
    pub uid: u32,
    /// How long the person is asked at most about the session's end.
    pub asked_at_most: Duration,
    /// Where the files that say where a caller of the machine's actions
    /// runs are read ([`crate::caller`]): the machine's control groups and
    /// logind's records.
    pub roots: atomos_peer::Roots,
}

impl Places {
    /// The machine's, for the person `uid`, as `environment` names them --
    /// the person asked about the session's end for at most
    /// [`ending::ASKED_AT_MOST`], a caller judged by the machine's files:
    /// the buses where atomos-dbus finds them
    /// ([`atomos_dbus::address::of`]): the system bus at
    /// `DBUS_SYSTEM_BUS_ADDRESS`, or where the D-Bus Specification puts it;
    /// the session bus at `DBUS_SESSION_BUS_ADDRESS` -- which the service's
    /// unit sets to the socket it is shown --, or at `bus` in the person's
    /// runtime directory, `XDG_RUNTIME_DIR`.
    ///
    /// # Errors
    ///
    /// [`Error::Unnamed`] where nothing names the session bus, or a bus's
    /// variable holds what is no text.
    pub fn of(uid: u32, environment: impl Fn(&str) -> Option<OsString>) -> Result<Self, Error> {
        Ok(Self {
            system_bus: address::of(Bus::System, &environment)?,
            session_bus: address::of(Bus::Session, &environment)?,
            uid,
            asked_at_most: ending::ASKED_AT_MOST,
            roots: atomos_peer::Roots::machine(),
        })
    }
}

/// Why the service ended.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A bus failed.
    #[error("the {bus} bus failed")]
    Bus {
        /// Which.
        bus: &'static str,
        /// What failed.
        #[source]
        source: connection::Error,
    },
    /// A message could not be made.
    #[error("a message could not be made")]
    Message(#[from] message::Error),
    /// A match rule could not be made.
    #[error("a match rule could not be made")]
    Rule(#[from] matching::Error),
    /// An answer could not be made.
    #[error("an answer could not be made")]
    Answer(#[from] interface::Error),
    /// The objects' descriptions break a rule of their grammars.
    #[error("the objects' descriptions cannot be served")]
    Described(#[from] atomos_dbus::description::Error),
    /// Nothing names the session bus, or a bus's variable holds what is no
    /// text.
    #[error(transparent)]
    Unnamed(#[from] address::Unnamed),
    /// Another holds the service's name.
    #[error("another process holds {name} on the session bus")]
    Taken {
        /// The name.
        name: &'static str,
    },
    /// The kernel failed the wait.
    #[error("the kernel failed the wait")]
    Kernel(#[from] atomos_syscall_process::Errno),
}

/// Why the session's end asked for was not made: the call's refusal.
#[derive(Debug, thiserror::Error)]
pub enum Unmade {
    /// Busy apps hold it off, and no desktop shell is there to ask the person.
    #[error(
        "busy apps hold the {end} off ({apps}), and no desktop shell is there to ask the person"
    )]
    NoShell {
        /// The end, as the journal says it.
        end: &'static str,
        /// The busy apps, by their identifiers.
        apps: String,
    },
    /// The shell did not open its dialog.
    #[error("the desktop shell did not ask the person")]
    NotAsked(#[source] connection::Error),
    /// logind refused it, or could not be asked.
    #[error("logind refused the {end}")]
    Refused {
        /// The end, as the journal says it.
        end: &'static str,
        /// What logind answered, or what failed.
        #[source]
        source: connection::Error,
    },
}

/// The end-session dialog asked: which end, who asks the person, and
/// until when.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Asking {
    end: End,
    /// The shell's unique name, the one whose answer is heard.
    shell: String,
    /// When the question is closed unanswered.
    until: Instant,
}

/// The service: its connections and what it holds.
#[derive(Debug)]
pub struct Service {
    system: Connection,
    session: Connection,
    uid: u32,
    /// The service's own user, the person it serves, whom the caller of a
    /// machine's action runs as.
    own: u32,
    /// Where the files that say where a caller runs are read.
    roots: atomos_peer::Roots,
    /// The objects served, from their descriptions.
    objects: Objects,
    held: Held,
    /// logind's inhibitors held for the inhibitions, by their cookies.
    forwarded: BTreeMap<u32, OwnedFd>,
    asking: Option<Asking>,
    /// How long the person is asked at most.
    asked_at_most: Duration,
    /// systemd's watch of the loop, from its first wait on.
    watched: Option<Watch>,
    /// What the journal was told last of each `Can` question logind did
    /// not answer, by logind's method: said again only once it changes, so
    /// that a refusal known and documented -- each opening of the power
    /// menu asks again -- fills no journal.
    unanswered: BTreeMap<&'static str, String>,
}

impl Service {
    /// The service at `places`, its name taken and its objects served.
    /// What it says goes to `journal`.
    ///
    /// # Errors
    ///
    /// [`Error`] where a bus cannot be reached, or another holds the name.
    pub fn start(
        places: &Places,
        journal: &mut dyn atomos_journal::Journal,
    ) -> Result<Self, Error> {
        let objects = Objects::new()?;
        let system = Connection::open(&places.system_bus, ANSWER).map_err(system_bus)?;
        let mut session = Connection::open(&places.session_bus, ANSWER).map_err(session_bus)?;
        // `Peer.GetMachineId` refused as no method, as the service refused
        // it before the connection answered `Peer`: apps reach it from
        // sandboxes that hide the machine's identity (decision 0150).
        session.keep_machine_identity();
        // Who leaves the bus, and the dialog's answers: heard before the
        // name is taken, so that no call comes before them.
        for rule in [owner::departures()?, dialog_rule()?] {
            session.add_match(&rule, ANSWER).map_err(session_bus)?;
        }
        // DBUS_NAME_FLAG_DO_NOT_QUEUE: one session manager a session.
        if session
            .request_name(gnome::NAME, 4, ANSWER)
            .map_err(session_bus)?
            != 1
        {
            return Err(Error::Taken {
                name: gnome::NAME.word(),
            });
        }
        journal.say(
            Priority::Info,
            &SESSION_MANAGER_SERVING,
            format_args!(
                "serving {} for the person {}: the apps' inhibitions forwarded to logind",
                gnome::NAME,
                places.uid
            ),
        );
        Ok(Self {
            system,
            session,
            uid: places.uid,
            own: atomos_syscall::process::getuid().as_raw(),
            roots: places.roots.clone(),
            objects,
            held: Held::new(Limits::SESSION),
            forwarded: BTreeMap::new(),
            asking: None,
            asked_at_most: places.asked_at_most,
            watched: None,
            unanswered: BTreeMap::new(),
        })
    }

    /// Waits for what comes next and answers it, keeping `supervisor`'s
    /// watch ([`Watch`]): the wake told before any work, alive at each
    /// half of the watchdog's time while it works -- calls that keep coming
    /// do not starve systemd's watchdog --, and at rest once a wait ran a
    /// half out with nothing to do.
    ///
    /// # Errors
    ///
    /// [`Error`] where a bus failed, which ends the service.
    pub fn serve_once(
        &mut self,
        journal: &mut dyn atomos_journal::Journal,
        supervisor: &mut dyn Supervisor,
    ) -> Result<(), Error> {
        let mut watched = self
            .watched
            .take()
            .unwrap_or_else(|| Watch::of(supervisor, Instant::now()));
        let served = self.served(journal, supervisor, &mut watched);
        self.watched = Some(watched);
        served
    }

    /// [`Service::serve_once`] with its watch.
    fn served(
        &mut self,
        journal: &mut dyn atomos_journal::Journal,
        supervisor: &mut dyn Supervisor,
        watched: &mut Watch,
    ) -> Result<(), Error> {
        let asked_until = self.asking.as_ref().map(|asking| asking.until);
        let bound = watched.until(supervisor, Instant::now(), asked_until);
        let came = self.wait(bound)?;
        let now = Instant::now();
        let closing = self.asking.take_if(|asking| asking.until <= now);
        watched.woken(supervisor, now, came || closing.is_some());
        if let Some(asking) = closing {
            self.closed(&asking, journal);
        }
        // Alive after each message, work that may be long -- never after a
        // turn with none, which would end the rest a wait with nothing due
        // began.
        while let Some(message) = self.session.receive(Duration::ZERO).map_err(session_bus)? {
            self.heard(&message, journal)?;
            watched.alive(supervisor, Instant::now());
        }
        while self
            .system
            .receive(Duration::ZERO)
            .map_err(system_bus)?
            .is_some()
        {
            watched.alive(supervisor, Instant::now());
        }
        Ok(())
    }

    /// Waits until a bus has something, the watch's `bound` comes or the
    /// question to the person ends -- not at all where a connection has a
    /// message read already ([`Connection::pending`]), which its socket
    /// will never say again: whether a bus has something.
    #[expect(
        clippy::disallowed_methods,
        reason = "a wait of its own over poll(2), standing when the row came, granted until 08-onebackoff takes it onto `poll_until`, by 2027-03-26 (ci/owners.tsv, decision 0149)"
    )]
    fn wait(&self, bound: Option<Instant>) -> Result<bool, Error> {
        if self.session.pending() || self.system.pending() {
            return Ok(true);
        }
        let longest = [bound, self.asking.as_ref().map(|asking| asking.until)]
            .into_iter()
            .flatten()
            .min()
            .map(|at| Timespec::from(at.saturating_duration_since(Instant::now())));
        let mut watched = [
            PollFd::new(&self.system, PollFlags::IN),
            PollFd::new(&self.session, PollFlags::IN),
        ];
        Ok(atomos_syscall::event::poll(&mut watched, longest.as_ref())? > 0)
    }

    /// What `message`, from the session bus, asks or tells.
    fn heard(
        &mut self,
        message: &Message,
        journal: &mut dyn atomos_journal::Journal,
    ) -> Result<(), Error> {
        let handled = interface::handled(message, &self.held, &self.objects)?;
        if let Some(refusal) = self.refused(message, &handled, journal)? {
            self.session.send(&refusal, ANSWER).map_err(session_bus)?;
            return Ok(());
        }
        let answer = match handled {
            Handled::Nothing => return self.signal(message, journal),
            Handled::Quiet => return Ok(()),
            Handled::Answer(answer) => answer,
            Handled::Inhibit(inhibition) => self.inhibit(message, inhibition, journal)?,
            Handled::Uninhibit { cookie, holder } => {
                let before = self.held.inhibited();
                match self.held.give_back(cookie, &holder) {
                    Ok(inhibition) => {
                        self.released(&[(cookie, inhibition)], before, journal)?;
                        interface::answered(message, Vec::new())?
                    }
                    Err(refusal) => interface::refusal(message, &refusal.to_string())?,
                }
            }
            Handled::End(end, mode) => self.end(message, end, mode, journal)?,
            Handled::Can(action) => match self.can(action, journal) {
                Ok(availability) => {
                    interface::answered(message, vec![availability.number().into()])?
                }
                Err(failure) => interface::forwarded(message, &failure, "logind did not answer")?,
            },
            Handled::Suspend => match self.suspend(journal) {
                Ok(()) => interface::answered(message, Vec::new())?,
                Err(failure) => interface::forwarded(message, &failure, "logind did not answer")?,
            },
        };
        self.session.send(&answer, ANSWER).map_err(session_bus)?;
        Ok(())
    }

    /// The refusal of `call`, which asks what `handled` says, where it asks
    /// the machine's suspend, power-off or restart of a caller other than
    /// the shell's top bar ([`crate::caller`]), which is said; `None` for
    /// every other call, and for the top bar's.
    fn refused(
        &mut self,
        call: &Message,
        handled: &Handled,
        journal: &mut dyn atomos_journal::Journal,
    ) -> Result<Option<Message>, Error> {
        let action = match handled {
            Handled::Suspend => "suspend",
            Handled::End(end @ (End::PowerOff | End::Restart), _) => end.word(),
            _ => return Ok(None),
        };
        let Err(why) = caller::judged(&mut self.session, call, self.own, &self.roots, ANSWER)
        else {
            return Ok(None);
        };
        let text = format!(
            "only the shell's top bar ({}) may ask the machine's {action}: {}",
            caller::panel_unit(),
            said(&why)
        );
        journal.say(
            Priority::Warning,
            &SESSION_ACTION_CALLER_REFUSED,
            format_args!("refused: {text}"),
        );
        Ok(Some(interface::denied(call, &text)?))
    }

    /// Holds `inhibition`, asked by `call`, forwarded to logind; its
    /// answer, the cookie or the refusal.
    fn inhibit(
        &mut self,
        call: &Message,
        inhibition: Inhibition,
        journal: &mut dyn atomos_journal::Journal,
    ) -> Result<Message, Error> {
        let what = logind_what(inhibition.flags);
        let who = named(&inhibition);
        let (reason, flags) = (inhibition.reason.clone(), inhibition.flags);
        let before = self.held.inhibited();
        let cookie = match self.held.hold(inhibition) {
            Ok(cookie) => cookie,
            Err(refusal) => {
                journal.say(
                    Priority::Warning,
                    &SESSION_INHIBITION_REFUSED,
                    format_args!("an inhibition of {who} refused: {refusal}"),
                );
                return Ok(interface::refusal(call, &refusal.to_string())?);
            }
        };
        let forwarded = match what {
            Some(what) => match self.forward(&what, &who, &reason) {
                Ok(descriptor) => {
                    self.forwarded.insert(cookie, descriptor);
                    format!("held at logind as {what}")
                }
                Err(error) => {
                    journal.say(
                        Priority::Warning,
                        &SESSION_INHIBITION_NOT_FORWARDED,
                        format_args!(
                            "logind holds no {what} for {who}, the session's end is asked still: {}",
                            said(&error)
                        ),
                    );
                    "held by the session alone, logind refused".to_owned()
                }
            },
            None => "held by the session alone".to_owned(),
        };
        journal.say(
            Priority::Info,
            &SESSION_INHIBITION_HELD,
            format_args!(
                "inhibition {cookie} of {who} ({:#x}, {reason:?}): {forwarded}",
                flags.bits()
            ),
        );
        let signal = interface::inhibitor_signal(&interface::INHIBITOR_ADDED, cookie)?;
        self.session.send(&signal, ANSWER).map_err(session_bus)?;
        self.changed(before)?;
        Ok(interface::answered(call, vec![cookie.into()])?)
    }

    /// logind's `block` inhibitor of `what` for `who`, saying `why`: its
    /// descriptor.
    fn forward(&mut self, what: &str, who: &str, why: &str) -> Result<OwnedFd, connection::Error> {
        let mut answer = self
            .system
            .call(&logind::inhibit(what, who, why)?, ANSWER)?;
        let mut descriptors = answer.take_fds();
        match answer.body()?.first().and_then(Value::unix_fd) {
            Some(0) if descriptors.len() == 1 => descriptors
                .pop()
                .ok_or(connection::Error::Unexpected { method: "Inhibit" }),
            _ => Err(connection::Error::Unexpected { method: "Inhibit" }),
        }
    }

    /// Lets go at logind of the inhibitions `gone`, which the session let go
    /// of, and says so on the bus: each one's removal, and what the session
    /// holds off where it changed from `before`.
    fn released(
        &mut self,
        gone: &[(u32, Inhibition)],
        before: Flags,
        journal: &mut dyn atomos_journal::Journal,
    ) -> Result<(), Error> {
        for (cookie, inhibition) in gone {
            // The descriptor closed: logind lets go of its inhibitor.
            self.forwarded.remove(cookie);
            journal.say(
                Priority::Info,
                &SESSION_INHIBITION_RELEASED,
                format_args!("inhibition {cookie} of {} let go", named(inhibition)),
            );
            let signal = interface::inhibitor_signal(&interface::INHIBITOR_REMOVED, *cookie)?;
            self.session.send(&signal, ANSWER).map_err(session_bus)?;
        }
        self.changed(before)
    }

    /// `PropertiesChanged` sent where what the session holds off changed
    /// from `before`.
    fn changed(&mut self, before: Flags) -> Result<(), Error> {
        let now = self.held.inhibited();
        if now != before {
            let changed = interface::actions_changed(now)?;
            self.session.send(&changed, ANSWER).map_err(session_bus)?;
        }
        Ok(())
    }

    /// What is no call on the session bus: a connection that left, the
    /// dialog's answer, or an answer that came after its call gave up
    /// waiting, which tells nothing.
    fn signal(
        &mut self,
        signal: &Message,
        journal: &mut dyn atomos_journal::Journal,
    ) -> Result<(), Error> {
        if let Some(name) = owner::left(signal) {
            return self.left(name.as_ref(), journal);
        }
        let sender = signal.sender().map(ToString::to_string);
        let member = signal.member().map_or_default(ToString::to_string);
        let from_the_shell = self
            .asking
            .as_ref()
            .is_some_and(|asking| sender.as_deref() == Some(asking.shell.as_str()));
        let interface = signal.interface().map(ToString::to_string);
        if from_the_shell
            && interface.as_deref() == Some(ending::DIALOG.word())
            && let Some(answer) = ending::answer(&member)
            && let Some(asking) = self.asking.take()
        {
            self.answered(&asking, answer, journal);
        }
        Ok(())
    }

    /// `peer`, a unique name of the bus, left it: what it held let go, and
    /// the dialog's asking ended where it was the shell that asked.
    fn left(&mut self, peer: &str, journal: &mut dyn atomos_journal::Journal) -> Result<(), Error> {
        let before = self.held.inhibited();
        let gone = self.held.left(peer);
        if !gone.is_empty() {
            self.released(&gone, before, journal)?;
        }
        if let Some(asking) = self.asking.take_if(|asking| asking.shell == peer) {
            self.answered(&asking, Answer::Kept, journal);
        }
        Ok(())
    }

    /// The person's answer in the dialog: the end confirmed, or the
    /// session kept.
    fn answered(
        &mut self,
        asking: &Asking,
        answer: Answer,
        journal: &mut dyn atomos_journal::Journal,
    ) {
        match answer {
            Answer::Kept => end_not_confirmed(
                journal,
                format_args!(
                    "the {} was not confirmed: the session goes on",
                    asking.end.word()
                ),
            ),
            Answer::Confirmed(end) => {
                journal.say(
                    Priority::Notice,
                    &SESSION_END_CONFIRMED,
                    format_args!("the {} confirmed", end.word()),
                );
                // An end not made is said where it is found, as an error:
                // the person confirmed it, and no call waits for its answer.
                let _unmade = self.ended(end, Priority::Error, journal);
            }
        }
    }

    /// The question to the person closed unanswered in its time: the
    /// dialog told to close, and the session kept.
    fn closed(&mut self, asking: &Asking, journal: &mut dyn atomos_journal::Journal) {
        end_not_confirmed(
            journal,
            format_args!(
                "the person did not answer about the {} in time: the dialog closed, the session goes on",
                asking.end.word()
            ),
        );
        self.close(&asking.shell, journal);
    }

    /// The dialog at `shell` told to close; where it cannot be, said.
    fn close(&mut self, shell: &str, journal: &mut dyn atomos_journal::Journal) {
        let closed = Message::method_call(ending::DIALOG_PATH, atomos_namespace::shell::CLOSE)
            .and_then(|call| call.with_interface(ending::DIALOG))
            .and_then(|call| call.with_destination(shell))
            .map_err(connection::Error::from)
            .and_then(|call| self.session.call(&call, ANSWER));
        if let Err(error) = closed {
            journal.say(
                Priority::Warning,
                &SESSION_END_DIALOG_NOT_CLOSED,
                format_args!(
                    "the desktop shell's dialog could not be closed: {}",
                    said(&error)
                ),
            );
        }
    }

    /// The session's `end`, asked in `mode` by `call`: its answer.
    fn end(
        &mut self,
        call: &Message,
        end: End,
        mode: Mode,
        journal: &mut dyn atomos_journal::Journal,
    ) -> Result<Message, Error> {
        if let Some(asking) = &self.asking {
            return Ok(interface::refusal(
                call,
                &format!("the person is being asked about the {}", asking.end.word()),
            )?);
        }
        match ending::course(mode, self.held.holding(Flags::LOGOUT)) {
            Course::Now => Ok(match self.ended(end, Priority::Warning, journal) {
                Ok(()) => interface::answered(call, Vec::new())?,
                Err(why) => interface::refusal(call, &said(&why))?,
            }),
            Course::Ask(busy) => match self.ask(end, &busy, journal)? {
                Ok(()) => Ok(interface::answered(call, Vec::new())?),
                Err(why) => Ok(interface::refusal(call, &said(&why))?),
            },
        }
    }

    /// The shell's dialog opened for `end`, listing the inhibitions `busy`:
    /// `Err` with why, where there is no shell to ask or it refused.
    fn ask(
        &mut self,
        end: End,
        busy: &[u32],
        journal: &mut dyn atomos_journal::Journal,
    ) -> Result<Result<(), Unmade>, Error> {
        let names: Vec<String> = busy
            .iter()
            .filter_map(|cookie| self.held.get(*cookie))
            .map(|held| held.application.clone())
            .collect();
        let Some(shell) = self
            .session
            .name_owner(ending::SHELL, ANSWER)
            .map_err(session_bus)?
        else {
            if busy.is_empty() {
                return Ok(self.ended(end, Priority::Warning, journal));
            }
            let why = Unmade::NoShell {
                end: end.word(),
                apps: names.join(", "),
            };
            end_not_made(journal, Priority::Warning, said(&why));
            return Ok(Err(why));
        };
        let paths = busy
            .iter()
            .map(|cookie| interface::inhibitor_path(*cookie))
            .collect::<Result<Vec<_>, _>>()
            .map_err(interface::Error::from)?;
        let body = vec![
            end.dialog_type().into(),
            0_u32.into(),
            ending::seconds_open(!busy.is_empty(), self.asked_at_most).into(),
            Array::of_paths(paths).into(),
        ];
        let open = Message::method_call(ending::DIALOG_PATH, atomos_namespace::shell::OPEN)?
            .with_interface(ending::DIALOG)?
            .with_destination(&shell)?
            .with_body(body)?;
        match self.session.call(&open, ANSWER) {
            Ok(_) => {
                journal.say(
                    Priority::Notice,
                    &SESSION_END_ASKED,
                    format_args!(
                        "the {} asked of the person, the busy apps listed: {}",
                        end.word(),
                        names.join(", ")
                    ),
                );
                self.asking = Some(Asking {
                    end,
                    shell: shell.to_string(),
                    until: Instant::now() + self.asked_at_most,
                });
                Ok(Ok(()))
            }
            // A bus gone fails the next read, which ends the service. A
            // dialog that opens after its call gave up is closed.
            Err(error) => {
                let why = Unmade::NotAsked(error);
                end_not_made(journal, Priority::Warning, said(&why));
                self.close(&shell, journal);
                Ok(Err(why))
            }
        }
    }

    /// The session's `end` made: `Err` with logind's words where it was
    /// refused or could not be asked -- a bus gone fails the next read,
    /// which ends the service -- said at `unmade`: an error where the
    /// person confirmed the end and no call answers them, a warning where
    /// the call that asked is refused with it.
    fn ended(
        &mut self,
        end: End,
        unmade: Priority,
        journal: &mut dyn atomos_journal::Journal,
    ) -> Result<(), Unmade> {
        let asked = match end {
            End::Logout => self.graphical_session().and_then(|session| {
                let session = session.ok_or(connection::Error::Unexpected { method: "Display" })?;
                self.system.call(&logind::terminate(&session)?, ANSWER)
            }),
            End::PowerOff => self.acted(Action::PowerOff),
            End::Restart => self.acted(Action::Restart),
        };
        match asked {
            Ok(_) => {
                journal.say(
                    Priority::Notice,
                    &SESSION_END_MADE,
                    format_args!("the {} asked of logind", end.word()),
                );
                Ok(())
            }
            Err(source) => {
                let why = Unmade::Refused {
                    end: end.word(),
                    source,
                };
                end_not_made(journal, unmade, said(&why));
                Err(why)
            }
        }
    }

    /// The person's graphical session's path at logind, where they have one.
    fn graphical_session(&mut self) -> Result<Option<String>, connection::Error> {
        let answer = self.system.call(&logind::user(self.uid)?, ANSWER)?;
        let user = answer
            .body()?
            .first()
            .and_then(|value| value.object_path().map(ToString::to_string))
            .ok_or(connection::Error::Unexpected { method: "GetUser" })?;
        let display =
            self.system
                .property(logind::LOGIND, &user, logind::USER, "Display", ANSWER)?;
        Ok(logind::display(&display))
    }

    /// logind's call that takes `action`, interactively: its answer.
    fn acted(&mut self, action: Action) -> Result<Message, connection::Error> {
        let call = action.act()?;
        self.system.call(&call, ANSWER)
    }

    /// Whether logind lets the person take `action`, its word read as
    /// gnome-session main reads it -- a word it does not know as
    /// unavailable, which is said --; logind's failure where it did not
    /// answer, which is said where it is not the one said last.
    fn can(
        &mut self,
        action: Action,
        journal: &mut dyn atomos_journal::Journal,
    ) -> Result<ActionAvailability, connection::Error> {
        let calls = action.calls();
        let asked = action
            .can()
            .map_err(connection::Error::from)
            .and_then(|call| self.system.call(&call, ANSWER))
            .and_then(|answer| {
                answer
                    .body()?
                    .first()
                    .and_then(Value::string)
                    .map(str::to_owned)
                    .ok_or(connection::Error::Unexpected { method: calls.can })
            });
        match asked {
            Ok(word) => {
                self.unanswered.remove(calls.can);
                Ok(logind::availability_of(&word).unwrap_or_else(|| {
                    journal.say(
                        Priority::Warning,
                        &SESSION_ACTION_WORD_UNKNOWN,
                        format_args!(
                            "logind said {word:?} to {}, a word not known: the machine may not {}",
                            calls.can, calls.verb
                        ),
                    );
                    ActionAvailability::Unavailable
                }))
            }
            Err(failure) => {
                let why = said(&failure);
                if self.unanswered.get(calls.can) != Some(&why) {
                    journal.say(
                        Priority::Warning,
                        &SESSION_END_ALLOWANCE_UNKNOWN,
                        format_args!(
                            "logind did not say whether the machine may {}: {why} (polkit's \
                             actions {})",
                            calls.verb,
                            calls.polkit.join(", ")
                        ),
                    );
                    self.unanswered.insert(calls.can, why);
                }
                Err(failure)
            }
        }
    }

    /// The machine suspended at once -- no dialog, as gnome-session main
    /// suspends it; logind, asked `Suspend(true)`, honours the apps'
    /// inhibitors, which gnome-session skips --; logind's failure where it
    /// refused or did not answer. Either is said, with the polkit actions
    /// logind checks.
    fn suspend(
        &mut self,
        journal: &mut dyn atomos_journal::Journal,
    ) -> Result<(), connection::Error> {
        match self.acted(Action::Suspend) {
            Ok(_) => {
                journal.say(
                    Priority::Notice,
                    &SESSION_SUSPEND_MADE,
                    "the suspend asked of logind",
                );
                Ok(())
            }
            Err(failure) => {
                journal.say(
                    Priority::Warning,
                    &SESSION_SUSPEND_NOT_MADE,
                    format_args!(
                        "logind refused the suspend: {} (polkit's actions {})",
                        said(&failure),
                        Action::Suspend.calls().polkit.join(", ")
                    ),
                );
                Err(failure)
            }
        }
    }
}

/// Who holds `inhibition`, as logind and the journal name it: the app's
/// identifier, or its connection's unique name where it gave none.
fn named(inhibition: &Inhibition) -> String {
    if inhibition.application.is_empty() {
        inhibition.holder.clone()
    } else {
        inhibition.application.clone()
    }
}

/// The match rule of the end-session dialog's answers.
fn dialog_rule() -> Result<MatchRule, matching::Error> {
    MatchRule::new()
        .kind(Kind::Signal)
        .interface(ending::DIALOG.word())?
        .path(ending::DIALOG_PATH)
}

/// The system bus's failure.
fn system_bus(source: connection::Error) -> Error {
    Error::Bus {
        bus: "system",
        source,
    }
}

/// The session bus's failure.
fn session_bus(source: connection::Error) -> Error {
    Error::Bus {
        bus: "session",
        source,
    }
}
