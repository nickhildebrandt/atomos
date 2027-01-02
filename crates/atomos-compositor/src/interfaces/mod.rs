// SPDX-License-Identifier: GPL-3.0-or-later

//! The compositor's privileged D-Bus interfaces (roadmap M22.10, decision
//! 0219): what the portal asks of the compositor on a person's consent,
//! served on the session's bus under `de.ts13.atomos.Compositor` at
//! `/de/ts13/atomos/Compositor`, through atomos's own D-Bus client
//! (`atomos-dbus`, decision 0150) in the compositor's own loop.
//!
//! Mutter and gnome-shell serve the same part as `org.gnome.Mutter.*` and
//! `org.gnome.Shell.*`; atomos's portal is its own (roadmap M22.42), and
//! the interfaces are atomos's, under its names, each made safer where
//! GNOME's is weak ([`screenshot`]). This slice serves the screenshot; the
//! screen cast through `PipeWire` is M22.81, display configuration, global
//! shortcuts, the service channel and introspection of windows M22.82.
//!
//! **Every privileged call is judged before it runs** (rulebook R22.35):
//! its sender is asked of the bus and judged by its pidfd, the person's
//! service manager anchored -- the holder of systemd's name on the session's
//! bus that the system's manager, asked on the system bus, names as hers
//! --, and the unit the sender is judged in asked of it -- installed, not
//! made at run time ([`callers`]). Each question goes out on its bus and
//! the loop goes on; the call runs when the last answer comes -- only the
//! asked's own: an answer of any other connection with a question's serial
//! is passed over -- and is answered `AccessDenied` where a judgment
//! refuses it.
//!
//! **The compositor's thread does not wait for the bus.** The connection
//! is opened and the name taken on a thread of their own ([`start`]), so
//! that no frame waits for the bus (rulebook R22.45); in the loop, nothing
//! waits on the bus but a send to the local socket, bounded by
//! [`SENDING`], and one turn reads at most [`BATCH`] messages, the rest at
//! the next turn, after the frame due.
//!
//! **Bounded.** At most [`JUDGING`] calls wait for their judgment, and a
//! sender has one at a time; past either, a call is answered
//! `LimitsExceeded` at once. A judgment not done within [`JUDGED_WITHIN`]
//! -- a manager that does not answer -- is refused at the next turn, so
//! that none holds its place for good: a bound of liveness, set by how long
//! the caller waits, not by how fast a machine answers. Captures are spaced
//! by their flash ([`crate::capture`]).
//!
//! **Said.** Every picture taken and every call refused is a line of the
//! journal, naming the sender, so that what was captured, and for whom, can
//! be read afterwards, with how long its judgment took; a judgment refused
//! for its time says which answer it waited for.
//!
//! What the interfaces answer anybody: `Introspect`, and `Ping` and
//! `GetMachineId` of `org.freedesktop.DBus.Peer`, which its connection
//! answers (atomos-dbus, decision 0150), as every D-Bus object does, none
//! saying anything of the screen; and the lock's state ([`lock`]), which
//! the session's every change of it signals.

pub mod callers;
pub mod lock;
pub mod screenshot;

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::net::Shutdown;
use std::num::{NonZeroU32, NonZeroUsize};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::rc::Rc;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use atomos_dbus::connection::{self, Connection, Credentials, REPLY_TIMEOUT};
use atomos_dbus::message::{self, Kind, Message};
use atomos_dbus::specified::{
    ACCESS_DENIED, BUS, FAILED, INVALID_ARGS, LIMITS_EXCEEDED, UNKNOWN_INTERFACE, UNKNOWN_METHOD,
    UNKNOWN_OBJECT,
};
use atomos_event_loop::{Generic, LoopHandle, Ping, PostAction, Received, make_ping};
use atomos_graphics::Ticket;
use atomos_journal::entry::{Entry, FieldName};
use atomos_journal::field::{Field, Technical};
use atomos_journal::message::compositor::{
    CALLER, COMPOSITOR_INTERFACES_SERVED, COMPOSITOR_INTERFACES_STOPPED,
    COMPOSITOR_SCREENSHOT_NOT_TAKEN, COMPOSITOR_SCREENSHOT_TAKEN, PICTURE_SIZE, REFUSAL,
};
use atomos_journal::{Priority, Said};
use atomos_namespace::ReverseDomainName;
use atomos_systemd_client::Answer;
use atomos_systemd_client::anchor::{self, Anchoring, Next, UserInstance};
use atomos_systemd_client::unit::Unit;

use crate::capture::{self, Asked, Delivery, Picture, Taken};
use crate::interfaces::callers::{Callers, Judged};
use crate::session::{self, Screen, Session};

/// The name the compositor holds on the session's bus.
pub const NAME: ReverseDomainName = atomos_namespace::name!("Compositor");

/// Its object.
pub const PATH: &str = atomos_namespace::reverse_domain_path!("Compositor");

/// What its object says of itself.
pub const INTROSPECTION: &str = include_str!(concat!(
    "../../data/",
    atomos_namespace::reverse_domain!("Compositor"),
    ".xml"
));

/// The most calls waiting for their judgment at once.
pub const JUDGING: usize = 16;

/// The longest a call waits for its judgment: half of what its caller waits
/// for the call's answer -- the portal, as every D-Bus library by default
/// ([`REPLY_TIMEOUT`]) -- the other half left to the capture and its
/// answer. A bound of liveness alone (decision 0219 point 4, amended
/// 2026-12-22): a call is judged by its answers, never by how soon they
/// come, and past the bound a manager that does not answer holds no place
/// for good. Four questions on the session's bus, the last to the
/// person's own manager, which a starved session, just after the manager
/// reloaded its units, answers in seconds rather than milliseconds
/// (measurement 0209), and three to the system's manager, which anchor
/// hers.
pub const JUDGED_WITHIN: Duration = Duration::from_secs(REPLY_TIMEOUT.as_secs() / 2);

/// The most messages one turn of the loop reads: a peer that floods the
/// object with calls that need no judgment holds no frame back.
pub const BATCH: usize = 64;

/// The longest opening the connection and taking the name take together:
/// as long as any caller of the bus waits for a reply, [`REPLY_TIMEOUT`]
/// (decision 0219, amended 2026-12-23). A bound of liveness alone: the
/// opening runs on a thread of its own ([`start`]) and holds no frame, so
/// a bus slow at a loaded login still gives the session its interfaces,
/// and only a bus silent all that while leaves it without them, said.
pub const OPENING: Duration = REPLY_TIMEOUT;

/// The longest a message waits to be written to the bus's socket, the
/// compositor's thread with it.
pub const SENDING: Duration = Duration::from_millis(250);

/// `RequestName`'s `DO_NOT_QUEUE`: the name now, or not at all.
const DO_NOT_QUEUE: u32 = 4;

/// `RequestName`'s answer for the name taken.
const PRIMARY_OWNER: u32 = 1;

/// The standard interface of an object's description, as the text a
/// call's interface is matched against.
const INTROSPECTABLE: &str = atomos_dbus::specified::INTROSPECTABLE.word();

/// The standard interface of a connection's liveness, as text.
const PEER: &str = atomos_dbus::specified::PEER.word();

atomos_error::error! {
    /// Why the interfaces could not be served, or stopped.
    #[derive(Debug)]
    pub enum Error {
        /// The bus failed.
        #[error("the session's bus failed")]
        Bus(#[from] connection::Error),
        /// The system bus, where the person's manager is anchored, failed.
        #[error("the system bus failed")]
        System(#[source] connection::Error),
        /// A message could not be made.
        #[error("a message could not be made")]
        Message(#[from] message::Error),
        /// A question to the person's service manager could not be made.
        #[error("a question to the person's service manager could not be made")]
        Manager(#[from] atomos_systemd_client::Error),
        /// Another connection holds the name.
        #[error("{NAME} is held by another connection (RequestName answered {answer})")]
        Taken {
            /// What `RequestName` answered.
            answer: u32,
        },
    }
}

atomos_error::error! {
    /// Why the interfaces opened on their own thread are not served.
    #[derive(Debug)]
    enum Unserved {
        /// They could not be opened.
        #[error(transparent)]
        Unopened(Error),
        /// The loop did not take them.
        #[error("the loop did not take them")]
        Registered(#[source] session::Error),
    }
}

atomos_error::error! {
    /// Why a call judged was answered with no picture.
    #[derive(Debug)]
    enum Unanswered {
        /// The capture was refused or failed.
        #[error(transparent)]
        Taken(capture::Error),
        /// The picture taken could not be handed over.
        #[error(transparent)]
        Handed(screenshot::Unanswerable),
    }
}

impl Unanswered {
    /// The standard error the call is answered with.
    const fn error_name(&self) -> ReverseDomainName {
        match self {
            Self::Taken(capture::Error::Outside { .. }) => INVALID_ARGS,
            Self::Taken(capture::Error::TooSoon { .. }) => LIMITS_EXCEEDED,
            // Refused for what the screen shows, not for who asks: a
            // security restriction of the moment (M22.83).
            Self::Taken(
                capture::Error::Locked | capture::Error::LockedSince | capture::Error::Prompting,
            ) => ACCESS_DENIED,
            Self::Taken(capture::Error::Away | capture::Error::Graphics(_)) | Self::Handed(_) => {
                FAILED
            }
        }
    }
}

/// A call judged and ready to run: the call, what it asks, and how long
/// its judgment took.
#[derive(Debug)]
pub struct Served {
    /// The call, to be answered.
    pub call: Message,
    /// What it asks for.
    pub asked: Asked,
    /// From the call read to its last answer read.
    pub judged_in: Duration,
}

/// A call waiting for its judgment: what it asks, since when, and the
/// question it waits on, since when.
#[derive(Debug)]
struct Judging {
    call: Message,
    sender: String,
    asked: Asked,
    since_us: i64,
    question: Question,
    asked_us: i64,
}

/// The question a call's judgment waits on, and who alone answers it.
#[derive(Debug)]
enum Question {
    /// Who the sender is, asked of the bus.
    Credentials,
    /// Who the person's manager is, anchored for the sender judged so: a
    /// question of the anchoring's, of the session's bus or the system's
    /// manager.
    Manager {
        /// The sender, as judged by its pidfd.
        judged: Judged,
        /// The anchoring under way.
        anchoring: Anchoring,
    },
    /// What the sender's unit is, asked of the manager by its unique name.
    Unit {
        /// The sender, as judged by its pidfd.
        judged: Judged,
        /// The manager, anchored.
        manager: UserInstance,
        /// How the manager's answer is read.
        reading: Answer<Unit>,
    },
}

impl Question {
    /// The answer it waits for, as a refusal for its time says it.
    fn said(&self) -> &'static str {
        match self {
            Self::Credentials => "the bus's answer of who the sender is",
            Self::Manager { anchoring, .. } => anchoring.awaited(),
            Self::Unit { .. } => "the manager's answer of what the sender's unit is",
        }
    }

    /// Whether `answer` is of the connection asked: the bus's own, the
    /// system's manager's, or the manager's -- or the bus's error for it,
    /// where the manager is gone.
    fn answered_by(&self, answer: &Message) -> bool {
        match self {
            Self::Credentials => from_the_bus(answer),
            Self::Manager { anchoring, .. } => anchoring.answers(answer),
            Self::Unit { manager, .. } => {
                from_the_bus(answer)
                    || answer
                        .sender()
                        .is_some_and(|sender| sender == manager.name())
            }
        }
    }
}

/// The interfaces on the session's bus: the connection, the one to the
/// system bus the person's manager is anchored on, who may call, and the
/// calls waiting for their judgment, by the bus and the serial of the
/// question each waits on.
#[derive(Debug)]
pub struct Interfaces {
    connection: Connection,
    system: Connection,
    callers: Callers,
    judging: BTreeMap<(anchor::Bus, NonZeroU32), Judging>,
    /// The captures started whose pixels the GPU has still to read back:
    /// each call, how long its judgment took, when it was started, and how
    /// many times the session had locked then ([`capture::released`]).
    capturing: BTreeMap<Ticket, (Message, Duration, i64, u64)>,
    /// What wakes the loop's next turn of the interfaces once a capture's
    /// pixels are read back, once they are in the loop ([`register`]).
    woken: Option<Ping>,
    /// Where the session delivers the captures' pictures, and where they
    /// are taken from: once the interfaces end, a picture still on its way
    /// is dropped with the send that fails.
    delivered: (mpsc::Sender<Taken>, mpsc::Receiver<Taken>),
    said: Vec<Noted>,
    /// The lock's state last signalled ([`lock`]); none before the first
    /// turn.
    locked: Option<bool>,
}

/// An entry the interfaces said, held until their turn says it: [`Said`]
/// and its fields of its own, each a name and its value.
pub type Noted = (Said, Vec<(FieldName, String)>);

/// Says `noted` through `record`, with its fields, each technical: a
/// caller's unique name on the bus, a picture's size, a refusal's word.
fn record_noted(record: &mut impl FnMut(&Entry<'_>), ((priority, message, line), fields): &Noted) {
    let fields: Vec<Field> = fields
        .iter()
        .map(|(name, value)| Field::new(name.clone(), &Technical(value)))
        .collect();
    record(&Entry::new(*priority, message, line).with(&fields));
}

impl Interfaces {
    /// The interfaces on the session's bus at `address`, its name taken,
    /// answering `callers`, the person's manager anchored on the system bus
    /// at `system`, within [`OPENING`].
    ///
    /// # Errors
    ///
    /// [`Error::Bus`] where the bus cannot be connected to or does not
    /// answer in time, [`Error::System`] where the system bus cannot,
    /// [`Error::Taken`] where another connection holds the name.
    pub fn open(address: &str, system: &str, callers: Callers) -> Result<Self, Error> {
        Self::opened((address, system), callers, OPENING)
    }

    /// [`Interfaces::open`] within `within`: the one way they are opened,
    /// its bound named apart so that a test holds that the bound ends the
    /// wait without waiting [`OPENING`] out.
    fn opened(
        (address, system): (&str, &str),
        callers: Callers,
        within: Duration,
    ) -> Result<Self, Error> {
        let start = Instant::now();
        let mut connection = Connection::open(address, within)?;
        let answer =
            connection.request_name(NAME, DO_NOT_QUEUE, within.saturating_sub(start.elapsed()))?;
        if answer != PRIMARY_OWNER {
            return Err(Error::Taken { answer });
        }
        let system = Connection::open(system, within.saturating_sub(start.elapsed()))
            .map_err(Error::System)?;
        Ok(Self {
            connection,
            system,
            callers,
            judging: BTreeMap::new(),
            capturing: BTreeMap::new(),
            woken: None,
            delivered: mpsc::channel(),
            said: Vec::new(),
            locked: None,
        })
    }

    /// The entries said since the last call, with their fields, taken.
    pub fn take_said(&mut self) -> Vec<Noted> {
        std::mem::take(&mut self.said)
    }

    /// How many calls wait for their judgment.
    #[must_use]
    pub fn judging(&self) -> usize {
        self.judging.len()
    }

    /// Whether a message either connection read already waits: the next
    /// turn reads it without the socket saying so.
    #[must_use]
    pub fn pending(&self) -> bool {
        self.connection.pending() || self.system.pending()
    }

    /// The system bus's socket: readable when the system's manager
    /// answered.
    #[must_use]
    pub fn system(&self) -> BorrowedFd<'_> {
        self.system.as_fd()
    }

    /// Ends the interfaces: each bus's socket shut both ways, whoever else
    /// holds a descriptor of it -- the loop's sources among them -- so that
    /// the bus lets go of the name at once, and the connections closed.
    pub fn end(self) {
        // A socket the bus closed already is shut as it is.
        for connection in [self.connection, self.system] {
            let _shut = UnixStream::from(OwnedFd::from(connection)).shutdown(Shutdown::Both);
        }
    }

    /// Reads what the bus sent at `now_us`, at most [`BATCH`] messages;
    /// answers what needs no judgment or fails it, refuses what waited for
    /// its judgment past [`JUDGED_WITHIN`], and hands back the calls
    /// judged and ready to run.
    ///
    /// # Errors
    ///
    /// [`Error`] where the bus failed: the interfaces stop.
    pub fn read(&mut self, now_us: i64) -> Result<Vec<Served>, Error> {
        // What waited too long first: an answer come late, the one message
        // that brought this turn, judges nothing.
        self.expire(now_us)?;
        let mut served = Vec::new();
        for _ in 0..BATCH {
            let Some(message) = self.connection.receive(Duration::ZERO)? else {
                break;
            };
            match message.kind() {
                Kind::MethodCall => self.called(message, now_us)?,
                Kind::MethodReturn | Kind::Error => {
                    served.extend(self.replied(anchor::Bus::Session, message, now_us)?);
                }
                Kind::Signal => {}
            }
        }
        // The system bus brings the system's manager's answers alone: no
        // name is held there, so whatever else comes is passed over.
        for _ in 0..BATCH {
            let Some(message) = self.system.receive(Duration::ZERO).map_err(Error::System)? else {
                break;
            };
            if matches!(message.kind(), Kind::MethodReturn | Kind::Error) {
                served.extend(self.replied(anchor::Bus::System, message, now_us)?);
            }
        }
        Ok(served)
    }

    /// The judgment that waits on the question `message` answers on `bus`,
    /// on by it at `now_us`, where its asked answered it: the call served
    /// where it is the last answer.
    fn replied(
        &mut self,
        bus: anchor::Bus,
        message: Message,
        now_us: i64,
    ) -> Result<Option<Served>, Error> {
        let judging = message
            .reply_serial()
            .map(|serial| (bus, serial))
            .filter(|asked| {
                self.judging
                    .get(asked)
                    .is_some_and(|judging| judging.question.answered_by(&message))
            })
            .and_then(|asked| self.judging.remove(&asked));
        match judging {
            Some(judging) => self.judged(judging, message, now_us),
            None => Ok(None),
        }
    }

    /// Answers `call`, judged in `judged_in`, with what was taken -- its
    /// pixels read back in `read_in`, from the capture's start to the turn
    /// that took them, where it was started -- or why nothing was.
    ///
    /// # Errors
    ///
    /// [`Error`] where the answer cannot be made or sent.
    pub fn answer(
        &mut self,
        call: &Message,
        judged_in: Duration,
        read_in: Option<Duration>,
        taken: Result<Picture, capture::Error>,
    ) -> Result<(), Error> {
        let sender = sender_of(call);
        let read =
            read_in.map_or_default(|read_in| format!(", read back in {}", milliseconds(read_in)));
        let handed = taken.map_err(Unanswered::Taken).and_then(|picture| {
            screenshot::answer(call, &picture)
                .map(|answer| (answer, picture.width, picture.height))
                .map_err(Unanswered::Handed)
        });
        let answer = match handed {
            Ok((answer, width, height)) => {
                self.said.push((
                    (
                        Priority::Info,
                        &COMPOSITOR_SCREENSHOT_TAKEN,
                        format!(
                            "took a picture of {width}x{height} for {sender}, judged in {}{read}",
                            milliseconds(judged_in)
                        ),
                    ),
                    vec![
                        (CALLER, sender.clone()),
                        (PICTURE_SIZE, format!("{width}x{height}")),
                    ],
                ));
                answer
            }
            Err(unanswered) => {
                let why = atomos_error::said(&unanswered);
                self.said.push((
                    (
                        Priority::Notice,
                        &COMPOSITOR_SCREENSHOT_NOT_TAKEN,
                        format!(
                            "took no picture for {sender}, judged in {}{read}: {why}",
                            milliseconds(judged_in)
                        ),
                    ),
                    Vec::new(),
                ));
                Message::error(call, unanswered.error_name(), &why)?
            }
        };
        self.send(&answer)
    }

    /// Reads what the bus sent and runs every call judged on `session`,
    /// at `now_us`; answers each capture whose pixels the GPU read back
    /// since. A capture started is answered at the turn after its read back,
    /// which the session's read backs' descriptor brings ([`register`]):
    /// the compositor's thread never waits for the GPU's copy.
    ///
    /// # Errors
    ///
    /// [`Error`] where the bus failed.
    pub fn serve<S: Screen>(&mut self, session: &mut Session<S>, now_us: i64) -> Result<(), Error> {
        // The lock as it is, signalled where it changed, before a call is
        // answered by it.
        let locked = session.desktop().is_locked();
        if self.locked.replace(locked) != Some(locked) {
            self.send(&lock::changed(PATH, locked)?)?;
        }
        for Served {
            call,
            asked,
            judged_in,
        } in self.read(now_us)?
        {
            let delivery = Delivery {
                to: self.delivered.0.clone(),
                wake: self.woken.clone(),
            };
            let locks = session.desktop().locks();
            match session.capture(asked, now_us, delivery) {
                Ok(ticket) => {
                    self.capturing
                        .insert(ticket, (call, judged_in, now_us, locks));
                }
                Err(refused) => self.answer(&call, judged_in, None, Err(refused))?,
            }
        }
        session.read_back();
        let read_back: Vec<_> = self
            .delivered
            .1
            .try_iter()
            .filter_map(|(ticket, taken)| {
                self.capturing
                    .remove(&ticket)
                    .map(|(call, judged_in, started_us, locks)| {
                        (call, judged_in, started_us, locks, taken)
                    })
            })
            .collect();
        // Handed on only where the session has not locked since it was
        // taken, however late its answer is made.
        let locks = session.desktop().locks();
        for (call, judged_in, started_us, taken_at, taken) in read_back {
            let read_in = between(started_us, now_us);
            let taken = capture::released(taken, taken_at, locks);
            self.answer(&call, judged_in, Some(read_in), taken)?;
        }
        Ok(())
    }

    /// A call to the connection: answered at once where it needs no
    /// judgment or fails without one, its sender asked of the bus where it
    /// is privileged.
    fn called(&mut self, call: Message, now_us: i64) -> Result<(), Error> {
        let path = call.path().map_or_default(ToString::to_string);
        let interface = call.interface().map(ToString::to_string);
        let member = call.member().map_or_default(ToString::to_string);
        let signature = call.signature().to_string();
        let of_screenshot = interface
            .as_deref()
            .is_none_or(|interface| interface == screenshot::INTERFACE.word());
        let answer = match (interface.as_deref(), member.as_str()) {
            (Some(INTROSPECTABLE) | None, "Introspect") => match introspected(&path) {
                Some(xml) => Message::method_return(&call)?.with_body(vec![xml.into()])?,
                None => unknown_object(&call, &path)?,
            },
            (Some(PEER) | None, "Ping") => Message::method_return(&call)?,
            (Some(standard @ (INTROSPECTABLE | PEER)), _) => Message::error(
                &call,
                UNKNOWN_METHOD,
                &format!("the interface {standard} has no method {member}"),
            )?,
            (Some(asked), _) if asked == lock::INTERFACE.word() && path == PATH => {
                // Locked where no turn said otherwise yet.
                match lock::answer(&call, &member, &signature, self.locked.unwrap_or(true)) {
                    Ok(answer) => answer?,
                    Err(error) => {
                        let name = match error {
                            lock::Error::UnknownMethod(_) => UNKNOWN_METHOD,
                            lock::Error::InvalidArgs(_) => INVALID_ARGS,
                        };
                        Message::error(&call, name, &atomos_error::said(&error))?
                    }
                }
            }
            _ if of_screenshot && path == PATH => {
                // A body that does not decode is of no method's signature.
                let body = call.body().unwrap_or(&[]);
                match screenshot::asked(&member, &signature, body) {
                    Ok(asked) => return self.judge(call, asked, now_us),
                    Err(error) => {
                        let name = match error {
                            screenshot::Error::UnknownMethod(_) => UNKNOWN_METHOD,
                            screenshot::Error::InvalidArgs { .. } => INVALID_ARGS,
                        };
                        Message::error(&call, name, &atomos_error::said(&error))?
                    }
                }
            }
            (Some(other), _) if path == PATH => Message::error(
                &call,
                UNKNOWN_INTERFACE,
                &format!("{PATH} has no interface {other}"),
            )?,
            _ => unknown_object(&call, &path)?,
        };
        self.send(&answer)
    }

    /// Asks the bus who sent `call`, which asks for `asked` at `now_us`,
    /// and keeps it until the answer comes: refused at once past the
    /// bounds.
    fn judge(&mut self, call: Message, asked: Asked, now_us: i64) -> Result<(), Error> {
        let sender = sender_of(&call);
        if let Some(why) = busy(&self.judging, &sender) {
            self.said.push((
                crate::journal::call_refused(format!("refused a call of {sender}: {why}")),
                vec![(CALLER, sender.clone()), (REFUSAL, BUSY.to_owned())],
            ));
            let answer = Message::error(&call, LIMITS_EXCEEDED, &why)?;
            return self.send(&answer);
        }
        let question = Credentials::asked(&sender)?;
        self.ask(
            anchor::Bus::Session,
            &question,
            Judging {
                call,
                sender,
                asked,
                since_us: now_us,
                question: Question::Credentials,
                asked_us: now_us,
            },
        )
    }

    /// Sends `question` on `bus`, and keeps `judging` until its answer
    /// comes.
    fn ask(&mut self, bus: anchor::Bus, question: &Message, judging: Judging) -> Result<(), Error> {
        let serial = match bus {
            anchor::Bus::Session => self.send_returning(question)?,
            anchor::Bus::System => self.system.send(question, SENDING).map_err(Error::System)?,
        };
        self.judging.insert((bus, serial), judging);
        Ok(())
    }

    /// The call `judging` judged by `answer` to its question, read at
    /// `now_us`: asked on, served where the last judgment lets it run,
    /// refused and answered where one does not.
    fn judged(
        &mut self,
        judging: Judging,
        answer: Message,
        now_us: i64,
    ) -> Result<Option<Served>, Error> {
        let Judging {
            call,
            sender,
            asked,
            since_us,
            question,
            ..
        } = judging;
        let next = match question {
            // The manager anchored for the sender judged: its first
            // question.
            Question::Credentials => self.callers.judged(&sender, answer).and_then(|judged| {
                let unit = self.callers.name_of(judged.unit);
                Callers::anchoring_begun(&sender, &unit).map(|(anchoring, asking)| {
                    let bus = asking.bus();
                    Some(Ok((
                        bus,
                        asking.into_message(),
                        Question::Manager { judged, anchoring },
                    )))
                })
            }),
            // The anchoring on, and once anchored, the unit asked of the
            // manager.
            Question::Manager { judged, anchoring } => {
                let unit = self.callers.name_of(judged.unit);
                Callers::anchoring(&sender, &unit, anchoring, answer).map(|next| {
                    Some(match next {
                        Next::Ask(anchoring, asking) => {
                            let bus = asking.bus();
                            Ok((
                                bus,
                                asking.into_message(),
                                Question::Manager { judged, anchoring },
                            ))
                        }
                        Next::Anchored(manager) => {
                            Callers::unit_asked(&manager, &unit).map(|(question, reading)| {
                                let unit = Question::Unit {
                                    judged,
                                    manager,
                                    reading,
                                };
                                (anchor::Bus::Session, question, unit)
                            })
                        }
                    })
                })
            }
            // The unit installed, and the process still in it.
            Question::Unit {
                judged, reading, ..
            } => Callers::installed(
                &sender,
                &self.callers.name_of(judged.unit),
                &reading,
                &answer,
            )
            .and_then(|()| self.callers.still(&sender, &judged))
            .map(|()| None),
        };
        match next {
            Ok(Some(following)) => {
                let (bus, question, asking) = following?;
                self.ask(
                    bus,
                    &question,
                    Judging {
                        call,
                        sender,
                        asked,
                        since_us,
                        question: asking,
                        asked_us: now_us,
                    },
                )?;
                Ok(None)
            }
            Ok(None) => Ok(Some(Served {
                call,
                asked,
                judged_in: between(since_us, now_us),
            })),
            Err(error) => {
                let judged_in = between(since_us, now_us);
                self.refuse(
                    &call,
                    (&atomos_error::said(&error), error.word()),
                    judged_in,
                )?;
                Ok(None)
            }
        }
    }

    /// Refuses every call that waited for its judgment past
    /// [`JUDGED_WITHIN`] at `now_us`, each saying which answer it waited
    /// for, and since when.
    fn expire(&mut self, now_us: i64) -> Result<(), Error> {
        let (late, waiting): (BTreeMap<_, _>, BTreeMap<_, _>) = std::mem::take(&mut self.judging)
            .into_iter()
            .partition(|(_, judging)| between(judging.since_us, now_us) > JUDGED_WITHIN);
        self.judging = waiting;
        for judging in late.into_values() {
            // What is said is what was read: an answer that came, but waits
            // unread for a turn of the loop come late, is not read either.
            let why = format!(
                "the judgment of {}'s call took longer than {}: {} was not read {} after it \
                 was asked, {} into the judgment",
                judging.sender,
                milliseconds(JUDGED_WITHIN),
                judging.question.said(),
                milliseconds(between(judging.asked_us, now_us)),
                milliseconds(between(judging.since_us, judging.asked_us)),
            );
            self.refuse(
                &judging.call,
                (&why, UNJUDGED),
                between(judging.since_us, now_us),
            )?;
        }
        Ok(())
    }

    /// Answers `call`, judged in `judged_in`, `AccessDenied` for `why` --
    /// its words and its word -- and says so with the judgment's time, the
    /// caller and the word in fields of their own.
    fn refuse(
        &mut self,
        call: &Message,
        (why, word): (&str, &'static str),
        judged_in: Duration,
    ) -> Result<(), Error> {
        self.said.push((
            crate::journal::call_refused(format!(
                "refused a call judged in {}: {why}",
                milliseconds(judged_in)
            )),
            vec![(CALLER, sender_of(call)), (REFUSAL, word.to_owned())],
        ));
        let refused = Message::error(call, ACCESS_DENIED, why)?;
        self.send(&refused)
    }

    /// Sends `message`, within [`SENDING`].
    fn send(&mut self, message: &Message) -> Result<(), Error> {
        self.send_returning(message).map(drop)
    }

    /// Sends `message`, within [`SENDING`]: its serial.
    fn send_returning(&mut self, message: &Message) -> Result<NonZeroU32, Error> {
        Ok(self.connection.send(message, SENDING)?)
    }
}

impl AsFd for Interfaces {
    /// The bus's socket: readable when the bus sent something.
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.connection.as_fd()
    }
}

/// Opens the interfaces on the session's bus at `address`, answering
/// `callers`, the person's manager anchored on the system bus at `system`,
/// on a thread of their own, and serves them in the loop of `handle` once
/// they are open ([`register`]); every entry said through `record`. Where
/// they cannot be opened, that is said, and the compositor runs without
/// them.
///
/// # Errors
///
/// When the thread cannot be started or the loop refuses its channel.
pub fn start<S: Screen + 'static>(
    handle: &LoopHandle<Session<S>>,
    (address, system): (String, String),
    callers: Callers,
    mut record: impl FnMut(&Entry<'_>) + Clone + 'static,
) -> Result<(), session::Error> {
    // The thread sends what it opened, once, into a channel of one; its
    // sender dropped with it, the channel says it closed and its source
    // leaves the loop.
    let (sender, opened) = atomos_event_loop::channel(NonZeroUsize::MIN)?;
    let loop_handle = handle.clone();
    handle.insert_source(opened, move |received, _: &mut Session<S>| {
        if let Received::Value(opened) = received {
            served_as_opened(opened, &loop_handle, &mut record);
        }
    })?;
    std::thread::Builder::new()
        .name(String::from("interfaces"))
        .spawn(move || {
            // The one value of a channel of one is never refused as full;
            // the loop may be gone by then, and nobody is left to tell.
            let _sent = sender.send(Interfaces::open(&address, &system, callers));
        })?;
    Ok(())
}

/// Serves in the loop of `handle` what the thread `opened`, and says
/// whether it is served through `record`.
fn served_as_opened<S: Screen + 'static>(
    opened: Result<Interfaces, Error>,
    handle: &LoopHandle<Session<S>>,
    record: &mut (impl FnMut(&Entry<'_>) + Clone + 'static),
) {
    let served = match opened {
        Ok(interfaces) => {
            register(handle, interfaces, record.clone()).map_err(Unserved::Registered)
        }
        Err(error) => Err(Unserved::Unopened(error)),
    };
    match served {
        Ok(()) => record(&Entry::new(
            Priority::Info,
            &COMPOSITOR_INTERFACES_SERVED,
            &format!("the privileged interfaces are served as {NAME} on the session's bus"),
        )),
        Err(unserved) => record(&crate::journal::interfaces_not_served(
            Priority::Warning,
            &format!(
                "the privileged interfaces are not served: {}",
                atomos_error::said(&unserved)
            ),
        )),
    }
}

/// Serves `interfaces` in the loop of `handle`: what either bus sends is
/// read when its socket says so, or when a turn left messages read and
/// waiting,
/// the calls judged run on the session, each capture answered at the turn
/// its pixels' read back brings -- the session pings the interfaces then
/// -- and every entry said through `record`.
/// A bus that fails ends the interfaces, not the compositor: it is said,
/// the connection closed, and both sources leave the loop -- the socket's
/// at once, the ping's at the next turn, its last [`Ping`] dropped, or,
/// where a capture is still read back, once the session dropped the
/// capture's (its picture dropped as it is delivered, nobody taking it) --
/// and with them everything of the interfaces, `record` too. No source holds the
/// loop's handle, so that nothing of the interfaces outlives them.
///
/// The interfaces are handed to the turn only once both sources are in the
/// loop: a source the loop refuses drops them, and their ping, with the
/// error, and what was put in already ends at its first turn -- nothing
/// serves them while it is said that they are not served.
///
/// # Errors
///
/// When the connection's descriptor cannot be duplicated, or the loop
/// refuses a source.
pub fn register<S: Screen + 'static>(
    handle: &LoopHandle<Session<S>>,
    interfaces: Interfaces,
    record: impl FnMut(&Entry<'_>) + 'static,
) -> Result<(), session::Error> {
    let socket = interfaces.as_fd().try_clone_to_owned()?;
    let system = interfaces.system().try_clone_to_owned()?;
    let (again, waiting) = make_ping()?;
    let turn = Rc::new(RefCell::new(Turn {
        serving: None,
        record,
    }));
    let by_ping = Rc::clone(&turn);
    handle.insert_source(waiting, move |(), session: &mut Session<S>| {
        // A clock that does not read leaves what waits read to the next
        // turn the socket brings, which says the clock's failure.
        let _turned = session
            .now_us()
            .map(|now_us| by_ping.borrow_mut().served(session, now_us));
    })?;
    for socket in [socket, system] {
        let by_socket = Rc::clone(&turn);
        let readable = Generic::<_, session::Error>::new(socket);
        handle.insert_source(readable, move |_, session: &mut Session<S>| {
            let now_us = session.now_us()?;
            Ok(by_socket.borrow_mut().served(session, now_us))
        })?;
    }
    // What came while the name was taken may wait read already.
    again.ping();
    // A capture's read back wakes the next turn by the same ping, which
    // the session holds until the GPU is done.
    let mut interfaces = interfaces;
    interfaces.woken = Some(again.clone());
    turn.borrow_mut().serving = Some((interfaces, again));
    Ok(())
}

/// What a turn of the loop serves: while they last, the interfaces and
/// the ping that brings the next turn where messages wait read -- whose
/// source removes itself once it is dropped with them -- and where their
/// lines are said.
struct Turn<F> {
    serving: Option<(Interfaces, Ping)>,
    record: F,
}

impl<F: FnMut(&Entry<'_>)> Turn<F> {
    /// Serves the interfaces on `session` at `now_us`: whether their
    /// sources go on.
    fn served<S: Screen>(&mut self, session: &mut Session<S>, now_us: i64) -> PostAction {
        let Some((mut interfaces, again)) = self.serving.take() else {
            return PostAction::Remove;
        };
        // Woken by the session at each change of the lock, to signal it.
        session.hear_lock_by(Some(again.clone()));
        let served = interfaces.serve(session, now_us);
        for noted in interfaces.take_said() {
            record_noted(&mut self.record, &noted);
        }
        match served {
            Ok(()) => {
                if interfaces.pending() {
                    again.ping();
                }
                self.serving = Some((interfaces, again));
                PostAction::Continue
            }
            Err(error) => {
                // Its ping dropped; its socket shut both ways, so that the
                // bus lets go of the name at once and the socket's source,
                // which holds a copy, hears the end too.
                drop(again);
                session.hear_lock_by(None);
                interfaces.end();
                (self.record)(&Entry::new(
                    Priority::Error,
                    &COMPOSITOR_INTERFACES_STOPPED,
                    &format!(
                        "the privileged interfaces stop: {}",
                        atomos_error::said(&error)
                    ),
                ));
                PostAction::Remove
            }
        }
    }
}

/// `time` as the journal says it: milliseconds, to the microsecond.
fn milliseconds(time: Duration) -> String {
    let micros = time.as_micros();
    format!("{}.{:03} ms", micros / 1000, micros % 1000)
}

/// The time from `from_us` to `to_us`, microseconds of one clock; none
/// where it went back.
fn between(from_us: i64, to_us: i64) -> Duration {
    u64::try_from(to_us.saturating_sub(from_us)).map_or(Duration::ZERO, Duration::from_micros)
}

/// Whether `message` is the bus's own: the driver's answer, and no other
/// connection's that took the serial of a question to it.
fn from_the_bus(message: &Message) -> bool {
    message.sender().is_some_and(|sender| sender == BUS.word())
}

/// Why a call of `sender` cannot wait for its judgment beside those
/// `judging`: the sender has one waiting, or [`JUDGING`] wait.
fn busy<K>(judging: &BTreeMap<K, Judging>, sender: &str) -> Option<String> {
    if judging.len() >= JUDGING {
        Some(format!("{JUDGING} calls wait for their judgment already"))
    } else if judging.values().any(|waiting| waiting.sender == sender) {
        Some(format!("a call of {sender} waits for its judgment already"))
    } else {
        None
    }
}

/// The sender of `call`, as the bus named it.
/// The word of a refusal of a caller whose earlier call still waits for
/// its judgment ([`busy`]).
const BUSY: &str = "busy";

/// The word of a refusal of a call not judged within [`JUDGED_WITHIN`].
const UNJUDGED: &str = "unjudged";

fn sender_of(call: &Message) -> String {
    call.sender().map_or_default(ToString::to_string)
}

/// What the object at `path` says of itself: [`INTROSPECTION`] at
/// [`PATH`], the one node below on the way to it, none elsewhere.
fn introspected(path: &str) -> Option<String> {
    if path == PATH {
        return Some(INTROSPECTION.to_owned());
    }
    let below = if path == "/" {
        PATH.strip_prefix('/')
    } else {
        PATH.strip_prefix(path)?.strip_prefix('/')
    }?;
    let child = below.split('/').next()?;
    Some(format!("<node>\n  <node name=\"{child}\"/>\n</node>\n"))
}

/// The answer to `call` of a path no object is at.
fn unknown_object(call: &Message, path: &str) -> Result<Message, message::Error> {
    Message::error(call, UNKNOWN_OBJECT, &format!("no object is at {path}"))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::num::NonZeroU32;
    use std::os::unix::net::UnixListener;
    use std::time::{Duration, Instant};

    use atomos_dbus::connection::{self, REPLY_TIMEOUT};
    use atomos_dbus::message::Message;
    use atomos_error::said;
    use atomos_syscall::fs::Unsealed;
    use atomos_syscall_process::Errno;
    use atomos_systemd_client::anchor::{self, Anchoring};
    use atomos_testkit::user_manager::anchored;
    use atomos_wayland::geometry::{Point, Rectangle, Size};

    use super::{
        ACCESS_DENIED, Error, FAILED, INVALID_ARGS, Interfaces, JUDGED_WITHIN, JUDGING, Judged,
        Judging, LIMITS_EXCEEDED, OPENING, Question, Unanswered, between, busy, from_the_bus,
        introspected, milliseconds,
    };
    use crate::capture::{self, Asked};
    use crate::interfaces::callers::Callers;
    use crate::interfaces::screenshot::Unanswerable;

    /// A call of `sender`.
    fn call_of(sender: &str) -> Message {
        Message::method_call("/de/ts13/atomos/Compositor", "Screen")
            .and_then(|call| call.with_sender(sender))
            .expect("a call")
    }

    /// The anchoring's first question, to the bus, of who holds systemd's
    /// name.
    fn asking_the_bus() -> Question {
        let (anchoring, _) = Anchoring::begin().expect("begun");
        Question::Manager {
            judged: judged(),
            anchoring,
        }
    }

    /// The question to the manager anchored, `:1.2`, of what the unit is.
    fn asking_the_manager() -> Question {
        let manager = anchored(":1.2");
        let (_, reading) = Callers::unit_asked(&manager, "a.service").expect("asked");
        Question::Unit {
            judged: judged(),
            manager,
            reading,
        }
    }

    /// This process, judged in the first unit allowed.
    fn judged() -> Judged {
        let pid = atomos_syscall_process::process::Pid::from_raw(
            i32::try_from(std::process::id()).expect("a number"),
        )
        .expect("not zero");
        Judged {
            unit: 0,
            credentials: atomos_dbus::connection::Credentials {
                uid: atomos_syscall::process::getuid().as_raw(),
                process: atomos_syscall::process::pidfd_open(
                    pid,
                    atomos_syscall::process::PidfdFlags::empty(),
                )
                .expect("a pidfd"),
            },
        }
    }

    /// A call of `sender` waiting for its judgment.
    fn waiting(sender: &str) -> Judging {
        Judging {
            call: call_of(sender),
            sender: sender.to_owned(),
            asked: Asked {
                area: None,
                cursor: false,
            },
            since_us: 0,
            question: Question::Credentials,
            asked_us: 0,
        }
    }

    #[test]
    fn only_the_bus_s_own_answer_judges() {
        assert!(from_the_bus(&call_of("org.freedesktop.DBus")));
        // Another connection that answers with a question's serial.
        assert!(!from_the_bus(&call_of(":1.9")));
        let unsent = Message::method_call("/", "Ping").expect("a call");
        assert!(!from_the_bus(&unsent));
    }

    #[test]
    fn the_manager_s_question_is_answered_by_the_manager_or_the_bus_and_the_others_by_the_bus() {
        let manager = asking_the_manager();
        // The manager's own answer, and the bus's error for a manager gone.
        assert!(manager.answered_by(&call_of(":1.2")));
        assert!(manager.answered_by(&call_of("org.freedesktop.DBus")));
        // A third connection, and the manager for a question of the bus's.
        assert!(!manager.answered_by(&call_of(":1.9")));
        assert!(!Question::Credentials.answered_by(&call_of(":1.2")));
        assert!(!asking_the_bus().answered_by(&call_of(":1.2")));
        assert!(asking_the_bus().answered_by(&call_of("org.freedesktop.DBus")));
    }

    #[test]
    fn a_judgment_has_half_its_caller_s_patience_and_the_capture_the_rest() {
        assert_eq!(JUDGED_WITHIN.as_secs(), 12);
        assert_eq!(REPLY_TIMEOUT.as_secs(), 25);
        assert!(JUDGED_WITHIN.saturating_mul(2) <= REPLY_TIMEOUT);
    }

    #[test]
    fn the_opening_waits_as_long_as_any_caller_of_the_bus_waits() {
        assert_eq!(OPENING, REPLY_TIMEOUT);
        assert_eq!(OPENING.as_secs(), 25);
    }

    #[test]
    fn a_bus_that_never_answers_is_given_up_when_the_opening_s_bound_ends() {
        // A stand-in bus: the kernel accepts the connection into its queue,
        // and nothing ever reads or answers it.
        let directory = atomos_testkit::shallow::directory("compositor-bus").expect("a directory");
        let path = directory.path().join("bus");
        let _silent = UnixListener::bind(&path).expect("bound");
        let within = Duration::from_millis(200);
        let start = Instant::now();
        let failed = Interfaces::opened(
            (
                &atomos_dbus::address::Address::of_socket(&path).to_string(),
                atomos_dbus::address::SYSTEM_BUS,
            ),
            Callers::machine(),
            within,
        )
        .expect_err("a silent bus opens nothing");
        // Ended by the bound, and not before it.
        assert!(
            matches!(failed, Error::Bus(connection::Error::TimedOut(given)) if given == within),
            "{failed:?}"
        );
        assert!(start.elapsed() >= within, "{:?}", start.elapsed());
    }

    #[test]
    fn a_time_is_said_in_milliseconds_to_the_microsecond() {
        assert_eq!(milliseconds(JUDGED_WITHIN), "12000.000 ms");
        assert_eq!(milliseconds(between(0, 2_554)), "2.554 ms");
        assert_eq!(milliseconds(between(0, 1_500_486)), "1500.486 ms");
        assert_eq!(milliseconds(between(5, 5)), "0.000 ms");
    }

    #[test]
    fn the_time_between_two_moments_of_one_clock_is_never_negative() {
        assert_eq!(between(1_000, 1_251_000).as_micros(), 1_250_000);
        assert_eq!(between(7, 7), Duration::ZERO);
        // A clock read in the other order, or a bound past either end.
        assert_eq!(between(2, 1), Duration::ZERO);
        assert_eq!(
            between(i64::MIN, i64::MAX).as_micros(),
            u128::from(i64::MAX.unsigned_abs())
        );
    }

    #[test]
    fn each_question_names_the_answer_it_waits_for() {
        assert_eq!(
            Question::Credentials.said(),
            "the bus's answer of who the sender is"
        );
        assert_eq!(
            asking_the_bus().said(),
            "the bus's answer of who holds systemd's name"
        );
        assert_eq!(
            asking_the_manager().said(),
            "the manager's answer of what the sender's unit is"
        );
    }

    #[test]
    fn one_call_per_sender_and_a_bounded_number_in_all_wait_for_judgment() {
        let mut judging = BTreeMap::new();
        assert_eq!(busy(&judging, ":1.1"), None);
        judging.insert((anchor::Bus::Session, NonZeroU32::MIN), waiting(":1.1"));
        assert_eq!(
            busy(&judging, ":1.1").as_deref(),
            Some("a call of :1.1 waits for its judgment already")
        );
        assert_eq!(busy(&judging, ":1.2"), None);
        for serial in 2..=u32::try_from(JUDGING).expect("a count") {
            // A question of the system bus's has a serial of its own.
            let bus = if serial % 2 == 0 {
                anchor::Bus::System
            } else {
                anchor::Bus::Session
            };
            judging.insert(
                (bus, NonZeroU32::new(serial).expect("not zero")),
                waiting(&format!(":2.{serial}")),
            );
        }
        assert_eq!(
            busy(&judging, ":1.2").as_deref(),
            Some("16 calls wait for their judgment already")
        );
    }

    #[test]
    fn a_capture_refused_or_failed_is_answered_by_its_standard_error() {
        let outside = capture::Error::Outside {
            area: Rectangle::default(),
            screen: Rectangle::new(Point::new(0, 0), Size::new(1, 1)),
        };
        let cases = [
            (Unanswered::Taken(outside), INVALID_ARGS),
            (
                Unanswered::Taken(capture::Error::TooSoon { since_us: 1 }),
                LIMITS_EXCEEDED,
            ),
            (Unanswered::Taken(capture::Error::Away), FAILED),
            (Unanswered::Taken(capture::Error::Locked), ACCESS_DENIED),
            (
                Unanswered::Taken(capture::Error::LockedSince),
                ACCESS_DENIED,
            ),
            (Unanswered::Taken(capture::Error::Prompting), ACCESS_DENIED),
            (
                Unanswered::Taken(capture::Error::Graphics(atomos_graphics::Error::Empty {
                    size: atomos_graphics::Size {
                        width: 0,
                        height: 0,
                    },
                })),
                FAILED,
            ),
            (
                Unanswered::Handed(Unanswerable::Sealed(Unsealed::Made(Errno::NOMEM))),
                FAILED,
            ),
        ];
        for (unanswered, name) in cases {
            assert_eq!(unanswered.error_name(), name, "{}", said(&unanswered));
        }
        assert_eq!(
            said(&Unanswered::Handed(Unanswerable::Sealed(Unsealed::Made(
                Errno::NOMEM
            )))),
            format!(
                "the picture could not be handed over in sealed memory: no memory file was made: {}",
                said(&Errno::NOMEM)
            )
        );
    }

    #[test]
    fn the_way_to_the_object_names_the_next_node_and_nothing_else_answers() {
        assert_eq!(
            introspected("/").as_deref(),
            Some("<node>\n  <node name=\"de\"/>\n</node>\n")
        );
        assert!(introspected("/de/ts13").is_some_and(|xml| xml.contains("\"atomos\"")));
        assert_eq!(introspected("/de/ts"), None);
        assert_eq!(introspected("/de/ts13/atomos/Compositor/below"), None);
    }
}
