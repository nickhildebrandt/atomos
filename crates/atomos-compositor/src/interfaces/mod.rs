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
//! GNOME's is weak ([`screenshot`]). They serve the screenshot and the
//! screen cast through `PipeWire` ([`screencast`], its streams on a thread
//! of their own, [`crate::streams`]); display configuration, global
//! shortcuts, the service channel and introspection of windows are M22.82.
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
pub mod screencast;
pub mod screenshot;

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::net::Shutdown;
use std::num::{NonZeroU32, NonZeroUsize};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

use atomos_dbus::connection::{self, Connection, Credentials, REPLY_TIMEOUT};
use atomos_dbus::message::{self, Argument, Kind, Message};
use atomos_dbus::owner::{self, NAME_OWNER_CHANGED};
use atomos_dbus::specified::{
    ACCESS_DENIED, BUS, BUS_PATH, FAILED, INVALID_ARGS, LIMITS_EXCEEDED, UNKNOWN_INTERFACE,
    UNKNOWN_METHOD, UNKNOWN_OBJECT,
};
use atomos_dbus::value::Value;
use atomos_event_loop::{Generic, LoopHandle, Ping, PostAction, Received, make_ping};
use atomos_graphics::Ticket;
use atomos_journal::entry::{Entry, FieldName};
use atomos_journal::field::{Field, Technical};
use atomos_journal::message::compositor::{
    CALLER, CAST_NODE, COMPOSITOR_CAST_ENDED, COMPOSITOR_CAST_NOT_STARTED, COMPOSITOR_CAST_STARTED,
    COMPOSITOR_INTERFACES_SERVED, COMPOSITOR_INTERFACES_STOPPED, COMPOSITOR_SCREENSHOT_NOT_TAKEN,
    COMPOSITOR_SCREENSHOT_TAKEN, PICTURE_SIZE, REFUSAL,
};
use atomos_journal::{Priority, Said};
use atomos_namespace::ReverseDomainName;
use atomos_pipewire::pod::Fraction;
use atomos_systemd_client::Answer;
use atomos_systemd_client::anchor::{self, Anchoring, Next, UserInstance};
use atomos_systemd_client::unit::Unit;
use atomos_wayland_server::Resource as _;

use crate::capture::{self, Asked, Delivery, Mailbox, Picture, Taken};
use crate::desktop::cast::{Cast, CastId, Ended};
use crate::interfaces::callers::{Callers, Judged};
use crate::interfaces::screencast::{Called, Recorded, Stopping};
use crate::session::{self, Screen, Session};
use crate::streams::{self, Streams, Told};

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

/// Why the interfaces could not be served, or stopped.
#[derive(Debug, thiserror::Error)]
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
    /// A rule of what the bus is to send could not be made.
    #[error("a rule of what the bus is to send could not be made")]
    Match(#[from] atomos_dbus::matching::Error),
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

/// Why the interfaces opened on their own thread are not served.
#[derive(Debug, thiserror::Error)]
enum Unserved {
    /// They could not be opened.
    #[error(transparent)]
    Unopened(Error),
    /// The loop did not take them.
    #[error("the loop did not take them")]
    Registered(#[source] session::Error),
}

/// Why a call judged was answered with no picture.
#[derive(Debug, thiserror::Error)]
enum Unanswered {
    /// The capture was refused or failed.
    #[error(transparent)]
    Taken(capture::Error),
    /// The picture taken could not be handed over.
    #[error(transparent)]
    Handed(screenshot::Unanswerable),
}

impl Unanswered {
    /// The standard error the call is answered with.
    const fn error_name(&self) -> ReverseDomainName {
        match self {
            Self::Taken(error) => refused_as(error),
            Self::Handed(_) => FAILED,
        }
    }
}

/// The standard error a call refused for `error` is answered with.
const fn refused_as(error: &capture::Error) -> ReverseDomainName {
    match error {
        capture::Error::Outside { .. } | capture::Error::Unshown => INVALID_ARGS,
        capture::Error::TooSoon { .. }
        | capture::Error::Oversized { .. }
        | capture::Error::TooManyPixels { .. } => LIMITS_EXCEEDED,
        // Refused for what the screen shows, not for who asks: a security
        // restriction of the moment (M22.83).
        capture::Error::Locked | capture::Error::LockedSince | capture::Error::Prompting => {
            ACCESS_DENIED
        }
        capture::Error::Away | capture::Error::Graphics(_) => FAILED,
    }
}

/// What a privileged call asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Privileged {
    /// A picture ([`screenshot`]).
    Picture(Asked),
    /// A stream ([`screencast`]): what it records, and whether the pointer
    /// is drawn into it.
    Cast {
        /// What it records.
        recorded: Recorded,
        /// Whether the pointer is drawn into it.
        cursor: bool,
    },
}

/// A call judged and ready to run: the call, what it asks, and how long
/// its judgment took.
#[derive(Debug)]
pub struct Served {
    /// The call, to be answered.
    pub call: Message,
    /// What it asks for.
    pub asked: Privileged,
    /// From the call read to its last answer read.
    pub judged_in: Duration,
}

/// A call waiting for its judgment: what it asks, since when, and the
/// question it waits on, since when.
#[derive(Debug)]
struct Judging {
    call: Message,
    sender: String,
    asked: Privileged,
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
    /// The directory the person's PipeWire's socket is in, where casts are
    /// streamed.
    pipewire: Option<PathBuf>,
    /// The streams' thread, from the first cast on.
    streams: Option<Streams>,
    /// Each cast, by its number.
    casts: BTreeMap<u64, Casting>,
    /// The callers whose leaving the bus is watched, a cast of theirs
    /// ending with them.
    watched: BTreeSet<String>,
    /// The callers whose owner of their name is asked of the bus, by the
    /// question's serial: one that left before its watch began.
    owners: BTreeMap<NonZeroU32, String>,
    /// The callers that left the bus since the last turn.
    gone: Vec<String>,
    /// The calls of `Stop` read since the last turn, and their nodes.
    stops: Vec<(Message, u32)>,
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

/// A cast a caller made: its call until its node is in the graph, and
/// then its node.
#[derive(Debug)]
struct Casting {
    id: CastId,
    sender: String,
    /// The call, answered once the node is in the graph; how long its
    /// judgment took, and when its stream was asked for.
    call: Option<(Message, Duration, i64)>,
    node: Option<u32>,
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
            pipewire: None,
            streams: None,
            casts: BTreeMap::new(),
            watched: BTreeSet::new(),
            owners: BTreeMap::new(),
            gone: Vec::new(),
            stops: Vec::new(),
            said: Vec::new(),
            locked: None,
        })
    }

    /// The interfaces streaming each cast through the person's PipeWire,
    /// whose socket ([`atomos_pipewire::connection::SOCKET`]) is in
    /// `directory`. Without one, every cast is refused.
    #[must_use]
    pub fn with_pipewire(mut self, directory: PathBuf) -> Self {
        self.pipewire = Some(directory);
        self
    }

    /// How many casts run, or wait for their node.
    #[must_use]
    pub fn casting(&self) -> usize {
        self.casts.len()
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
                    if self.owned(&message) {
                        continue;
                    }
                    served.extend(self.replied(anchor::Bus::Session, message, now_us)?);
                }
                Kind::Signal => self.signalled(&message),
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
            let asked = match asked {
                Privileged::Picture(asked) => asked,
                Privileged::Cast { recorded, cursor } => {
                    self.record(session, call, judged_in, &recorded, cursor, now_us)?;
                    continue;
                }
            };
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
        self.follow_casts(session, now_us)
    }

    /// Runs `call`, judged in `judged_in`, which asks for a stream of
    /// `recorded` on `session` at `now_us`: the cast started and its
    /// stream asked of the streams' thread, the call answered once its
    /// node is in the graph ([`Interfaces::follow_casts`]); refused at once
    /// where it cannot be.
    fn record<S: Screen>(
        &mut self,
        session: &mut Session<S>,
        call: Message,
        judged_in: Duration,
        recorded: &Recorded,
        cursor: bool,
        now_us: i64,
    ) -> Result<(), Error> {
        let sender = sender_of(&call);
        let started = room(self.casts.len())
            .and_then(|()| Self::cast_of(session, recorded))
            .and_then(|cast| self.started(session, cast, cursor, now_us));
        match started {
            Ok(id) => {
                self.casts.insert(
                    id.number(),
                    Casting {
                        id,
                        sender: sender.clone(),
                        call: Some((call, judged_in, now_us)),
                        node: None,
                    },
                );
                self.watch(&sender)
            }
            Err((name, why)) => {
                self.said.push((
                    (
                        Priority::Notice,
                        &COMPOSITOR_CAST_NOT_STARTED,
                        format!(
                            "started no cast for {sender}, judged in {}: {why}",
                            milliseconds(judged_in)
                        ),
                    ),
                    vec![(CALLER, sender.clone())],
                ));
                let refusal = Message::error(&call, name, &why)?;
                self.send(&refusal)
            }
        }
    }

    /// What `recorded` names on `session`'s desktop; the error and why
    /// where it names nothing.
    fn cast_of<S: Screen>(
        session: &Session<S>,
        recorded: &Recorded,
    ) -> Result<Cast, (ReverseDomainName, String)> {
        match recorded {
            Recorded::Window(number) => session
                .desktop()
                .windows()
                .iter()
                .find(|window| {
                    window.number.0 == *number && window.part.is_none() && window.location.is_some()
                })
                .map(|window| Cast::Window(window.toplevel.wl_surface().id()))
                .ok_or_else(|| (INVALID_ARGS, format!("no window is numbered {number}"))),
            Recorded::Output(name) => Ok(Cast::Output(name.clone())),
            Recorded::Area(area) => Ok(Cast::Area(*area)),
        }
    }

    /// The cast of `cast` started on `session` at `now_us`, the pointer in
    /// its pictures where `cursor` says, and its stream asked of the
    /// streams' thread -- started with the first; the error and why where
    /// it was not.
    fn started<S: Screen>(
        &mut self,
        session: &mut Session<S>,
        cast: Cast,
        cursor: bool,
        now_us: i64,
    ) -> Result<CastId, (ReverseDomainName, String)> {
        let Some(directory) = self.pipewire.clone() else {
            return Err((
                FAILED,
                "the compositor has no PipeWire to stream to".to_owned(),
            ));
        };
        // Started with the first stream.
        let streams = match self.streams.take() {
            Some(streams) => streams,
            None => streams_started(directory, self.woken.clone())?,
        };
        let streams = self.streams.insert(streams);
        let mailbox = Arc::new(Mailbox::new(streams.pictures()));
        // A cast whose window or output goes is ended at the next turn.
        session.wake_once_casts_end(self.woken.clone());
        let (id, size) = session
            .start_cast(cast, cursor, Some(Arc::clone(&mailbox)), now_us)
            .map_err(|error| (refused_as(&error), atomos_error::said(&error)))?;
        // One the thread does not take is refused at its bound, as one
        // whose node never comes.
        streams.ask(streams::Asked::Start {
            cast: id.number(),
            width: size.width,
            height: size.height,
            // At most a picture a refresh of the primary output.
            rate: Fraction {
                numerator: 1_000_000,
                denominator: u32::try_from(session.refresh_interval_us()).unwrap_or(u32::MAX),
            },
            mailbox,
        });
        Ok(id)
    }

    /// Asks the bus to say when `sender` leaves it, once: its casts end
    /// with it. Then asks whether it is still on it -- one that left
    /// before the match was added is said by no signal --, as GLib's
    /// `g_bus_watch_name` does.
    fn watch(&mut self, sender: &str) -> Result<(), Error> {
        if !self.watched.insert(sender.to_owned()) {
            return Ok(());
        }
        // Its answer is passed over, as no judgment waits for it.
        self.send(&leaving_matched("AddMatch", sender)?)?;
        let owner = Message::method_call(BUS_PATH, "GetNameOwner")
            .and_then(|call| call.with_interface(BUS))
            .and_then(|call| call.with_destination(BUS.word()))
            .and_then(|call| call.with_body(vec![Value::String(sender.to_owned())]))?;
        let serial = self.send_returning(&owner)?;
        self.owners.insert(serial, sender.to_owned());
        Ok(())
    }

    /// Asks the bus no more to say when `sender` leaves it, its last cast
    /// ended -- by its leaving, too, for the rule stays the compositor's
    /// until it is taken off: the rule of [`Interfaces::watch`] taken off.
    fn unwatch(&mut self, sender: &str) -> Result<(), Error> {
        self.watched.remove(sender);
        // Its answer is passed over, as the watch's is.
        self.send(&leaving_matched("RemoveMatch", sender)?)
    }

    /// Whether `answer` is the bus's to a question of [`Interfaces::watch`]:
    /// taken, its caller gone where the bus knows no owner of its name.
    fn owned(&mut self, answer: &Message) -> bool {
        let Some(sender) = answer
            .reply_serial()
            .filter(|_| from_the_bus(answer))
            .and_then(|serial| self.owners.remove(&serial))
        else {
            return false;
        };
        if answer.kind() == Kind::Error {
            self.gone.push(sender);
        }
        true
    }

    /// A signal the bus sent: a caller watched that left it is kept for
    /// the turn, which ends its casts.
    fn signalled(&mut self, signal: &Message) {
        if !from_the_bus(signal)
            || signal
                .member()
                .is_none_or(|member| member != NAME_OWNER_CHANGED)
        {
            return;
        }
        // The rule asks for a watched caller's leaving alone.
        self.gone.extend(left(signal));
    }

    /// Follows the casts on `session` at `now_us`: each node in the graph
    /// answered to its call; each stream that ended, or whose window or
    /// output went, or whose caller left the bus, or asked to stop, ended;
    /// a stream still not in the graph past [`JUDGED_WITHIN`] refused.
    ///
    /// # Errors
    ///
    /// [`Error`] where an answer cannot be made or sent.
    fn follow_casts<S: Screen>(
        &mut self,
        session: &mut Session<S>,
        now_us: i64,
    ) -> Result<(), Error> {
        let told = self.streams.as_ref().map_or_default(Streams::take_told);
        for told in told {
            match told {
                Told::Started { cast, node } => self.answer_started(cast, node, now_us)?,
                // Of a cast ended meanwhile, passed over.
                Told::Streaming { cast, streaming } => self
                    .casts
                    .get(&cast)
                    .iter()
                    .for_each(|casting| session.stream_cast(casting.id, streaming)),
                Told::Ended { cast, why } => {
                    let ending = (why.as_str(), Some(Stopping::Failed));
                    self.end_cast(session, cast, ending, now_us)?;
                }
            }
        }
        for (id, ended) in session.take_casts_ended() {
            let why = match ended {
                Ended::Gone => "what it showed is gone",
                Ended::Locked => "the session locked",
            };
            let ending = (why, Some(Stopping::from(ended)));
            self.end_cast(session, id.number(), ending, now_us)?;
        }
        let late: Vec<u64> = self
            .casts
            .iter()
            .filter(|(_, casting)| {
                casting
                    .call
                    .as_ref()
                    .is_some_and(|(_, _, asked_us)| between(*asked_us, now_us) > JUDGED_WITHIN)
            })
            .map(|(cast, _)| *cast)
            .collect();
        for cast in late {
            let why = format!(
                "its node was not in the graph {} after it was asked for",
                milliseconds(JUDGED_WITHIN)
            );
            self.end_cast(session, cast, (&why, None), now_us)?;
        }
        for sender in std::mem::take(&mut self.gone) {
            let theirs: Vec<u64> = self
                .casts
                .iter()
                .filter(|(_, casting)| casting.sender == sender)
                .map(|(cast, _)| *cast)
                .collect();
            for cast in theirs {
                // Told to nobody: it left.
                let why = format!("{sender} left the bus");
                self.end_cast(session, cast, (&why, None), now_us)?;
            }
        }
        for (call, node) in std::mem::take(&mut self.stops) {
            let sender = sender_of(&call);
            let theirs = self
                .casts
                .iter()
                .find(|(_, casting)| casting.sender == sender && casting.node == Some(node))
                .map(|(cast, _)| *cast);
            let answer = match theirs {
                Some(cast) => {
                    let why = format!("{sender} stopped it");
                    let ending = (why.as_str(), Some(Stopping::Stopped));
                    self.end_cast(session, cast, ending, now_us)?;
                    Message::method_return(&call)?
                }
                None => Message::error(
                    &call,
                    INVALID_ARGS,
                    &format!("{sender} streams no node {node}"),
                )?,
            };
            self.send(&answer)?;
        }
        // A caller whose last cast ended is watched no more.
        let unwatched: Vec<String> = self
            .watched
            .iter()
            .filter(|sender| {
                !self
                    .casts
                    .values()
                    .any(|casting| casting.sender == **sender)
            })
            .cloned()
            .collect();
        for sender in unwatched {
            self.unwatch(&sender)?;
        }
        Ok(())
    }

    /// Ends the cast `cast` on `session` at `now_us` for `why`: its stream
    /// ended, its call refused where it still waits, and said; once its
    /// node was answered, its caller told by [`screencast::STOPPED`] where
    /// `stopping` names a reason it is told.
    fn end_cast<S: Screen>(
        &mut self,
        session: &mut Session<S>,
        cast: u64,
        (why, stopping): (&str, Option<Stopping>),
        now_us: i64,
    ) -> Result<(), Error> {
        // A cast ended already -- its stream's end told after its call was
        // refused -- is ended once.
        self.casts
            .remove(&cast)
            .map(|casting| self.ended(session, (cast, casting), (why, stopping), now_us))
            .transpose()
            .map(drop)
    }

    /// Ends `casting`, the cast `cast`, on `session` at `now_us` for `why`,
    /// its caller told where `stopping` says.
    ///
    /// # Errors
    ///
    /// As [`Interfaces::end_cast`].
    fn ended<S: Screen>(
        &mut self,
        session: &mut Session<S>,
        (cast, casting): (u64, Casting),
        (why, stopping): (&str, Option<Stopping>),
        now_us: i64,
    ) -> Result<(), Error> {
        session.end_cast(casting.id, now_us);
        // Its stream asked to end: a cast runs only once its thread does.
        self.streams.iter().for_each(|streams| streams.stop(cast));
        self.said.push((
            (
                Priority::Info,
                &COMPOSITOR_CAST_ENDED,
                format!("cast {cast} of {} ended: {why}", casting.sender),
            ),
            vec![(CALLER, casting.sender.clone())],
        ));
        // A call still waiting is refused; a node answered is said to have
        // stopped, to its caller alone.
        let told = match (casting.call, casting.node.zip(stopping)) {
            (Some((call, _, _)), _) => Some(Message::error(&call, FAILED, why)?),
            (None, Some((node, stopping))) => Some(stopped(&casting.sender, node, stopping)?),
            (None, None) => None,
        };
        told.map(|told| self.send(&told)).transpose().map(drop)
    }

    /// Answers the call of the cast `cast`, whose node `node` is in the
    /// graph, where it still waits -- not where the cast ended first.
    ///
    /// # Errors
    ///
    /// [`Error`] where the answer cannot be made or sent.
    fn answer_started(&mut self, cast: u64, node: u32, now_us: i64) -> Result<(), Error> {
        let waiting = self.casts.get_mut(&cast).and_then(|casting| {
            casting.node = Some(node);
            casting
                .call
                .take()
                .map(|call| (casting.sender.clone(), call))
        });
        waiting
            .map(|(sender, (call, judged_in, asked_us))| {
                self.said.push((
                    (
                        Priority::Info,
                        &COMPOSITOR_CAST_STARTED,
                        format!(
                            "started cast {cast} as node {node} for {sender}, judged in {}, \
                             in the graph {} after",
                            milliseconds(judged_in),
                            milliseconds(between(asked_us, now_us))
                        ),
                    ),
                    vec![(CALLER, sender.clone()), (CAST_NODE, node.to_string())],
                ));
                let answer = Message::method_return(&call)?.with_body(vec![Value::Uint32(node)])?;
                self.send(&answer)
            })
            .transpose()
            .map(drop)
    }

    /// Ends every cast on `session` at `now_us`, said: the interfaces stop,
    /// and nobody could stop them any more.
    fn end_casts<S: Screen>(&mut self, session: &mut Session<S>, now_us: i64) {
        // No call is refused: the bus failed, and a refusal would wait on
        // the compositor's thread for nobody.
        for casting in self.casts.values_mut() {
            casting.call = None;
        }
        // Nothing is woken for them any more.
        session.wake_once_casts_end(None);
        let casts: Vec<u64> = self.casts.keys().copied().collect();
        for cast in casts {
            // The bus failed: the casts end all the same.
            let ending = ("the privileged interfaces stop", None);
            let _ended = self.end_cast(session, cast, ending, now_us);
        }
    }

    /// A call to the connection: answered at once where it needs no
    /// judgment or fails without one, its sender asked of the bus where it
    /// is privileged.
    fn called(&mut self, call: Message, now_us: i64) -> Result<(), Error> {
        let path = call.path().map_or_default(ToString::to_string);
        let interface = call.interface().map(ToString::to_string);
        let member = call.member().map_or_default(ToString::to_string);
        let signature = call.signature().to_string();
        // A call of no interface is the screen cast's where it names one
        // of its methods, else the screenshot's.
        let of_screencast = match interface.as_deref() {
            Some(interface) => interface == screencast::INTERFACE.word(),
            None => screencast::METHODS.contains(&member.as_str()),
        };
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
            _ if of_screencast && path == PATH => {
                // A body that does not decode is of no method's signature.
                let body = call.body().unwrap_or(&[]);
                match screencast::asked(&member, &signature, body) {
                    Ok(Called::Record { recorded, cursor }) => {
                        return self.judge(call, Privileged::Cast { recorded, cursor }, now_us);
                    }
                    Ok(Called::Stop { node }) => {
                        // Answered at the turn, which ends the stream.
                        self.stops.push((call, node));
                        return Ok(());
                    }
                    Err(error) => {
                        let name = match error {
                            screencast::Error::UnknownMethod(_) => UNKNOWN_METHOD,
                            screencast::Error::InvalidArgs { .. } => INVALID_ARGS,
                        };
                        Message::error(&call, name, &atomos_error::said(&error))?
                    }
                }
            }
            _ if of_screenshot && path == PATH => {
                // A body that does not decode is of no method's signature.
                let body = call.body().unwrap_or(&[]);
                match screenshot::asked(&member, &signature, body) {
                    Ok(asked) => return self.judge(call, Privileged::Picture(asked), now_us),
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
    fn judge(&mut self, call: Message, asked: Privileged, now_us: i64) -> Result<(), Error> {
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
    pipewire: Option<PathBuf>,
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
            let opened =
                Interfaces::open(&address, &system, callers).map(|interfaces| match pipewire {
                    Some(directory) => interfaces.with_pipewire(directory),
                    None => interfaces,
                });
            let _sent = sender.send(opened);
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
        // Failed, they stop: every cast ends with them, and is said.
        if served.is_err() {
            interfaces.end_casts(session, now_us);
        }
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

/// Whether a cast more has room beside the `casting` that run: no more
/// than [`streams::MOST_STREAMS`] run at once; the error and why where
/// none has.
fn room(casting: usize) -> Result<(), (ReverseDomainName, String)> {
    if casting < streams::MOST_STREAMS {
        return Ok(());
    }
    Err((
        LIMITS_EXCEEDED,
        format!("{} streams run already", streams::MOST_STREAMS),
    ))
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

/// The call `member` -- `AddMatch` or `RemoveMatch` -- of the rule that
/// has the bus say when `sender` leaves it: the one follower's rule of a
/// name's owner ([`owner::rule`]), its `NameOwnerChanged` of the name, with
/// no new owner.
fn leaving_matched(member: &str, sender: &str) -> Result<Message, Error> {
    // Its leaving alone: no new owner.
    let rule = owner::rule(sender).and_then(|rule| rule.argument(2, ""))?;
    let call = Message::method_call(BUS_PATH, member)
        .and_then(|call| call.with_interface(BUS))
        .and_then(|call| call.with_destination(BUS.word()))
        .and_then(|call| call.with_body(vec![Value::String(rule.to_string())]))?;
    Ok(call)
}

/// The signal [`screencast::STOPPED`] to `caller` alone: its stream of
/// `node` ended, for `stopping`.
fn stopped(caller: &str, node: u32, stopping: Stopping) -> Result<Message, message::Error> {
    Message::signal(PATH, screencast::INTERFACE, screencast::STOPPED)?
        .with_destination(caller)?
        .with_body(vec![
            Value::Uint32(node),
            Value::String(stopping.word().to_owned()),
        ])
}

/// The name a bus's `NameOwnerChanged` says the owner of: its first
/// argument, where it is one.
fn left(signal: &Message) -> Option<String> {
    match signal.argument(0) {
        Some(Argument::Text(name)) => Some(name.to_owned()),
        Some(Argument::Path(_) | Argument::Other) | None => None,
    }
}

/// The streams' thread started, streaming to the PipeWire whose socket is
/// in `directory` and pinging `woken` as it tells; the error and why where
/// it was not.
fn streams_started(
    directory: PathBuf,
    woken: Option<Ping>,
) -> Result<Streams, (ReverseDomainName, String)> {
    Streams::start(directory, woken).map_err(|error| not_started(&error))
}

/// Why a cast was refused, its streams' thread not started for `error`.
fn not_started(error: &std::io::Error) -> (ReverseDomainName, String) {
    (
        FAILED,
        format!(
            "the streams' thread could not be started: {}",
            atomos_error::said(error)
        ),
    )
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
        ACCESS_DENIED, BUS, BUS_PATH, Error, FAILED, INVALID_ARGS, Interfaces, JUDGED_WITHIN,
        JUDGING, Judged, Judging, LIMITS_EXCEEDED, NAME_OWNER_CHANGED, OPENING, Privileged,
        Question, Unanswered, between, busy, from_the_bus, introspected, left, milliseconds,
        not_started, room,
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
            asked: Privileged::Picture(Asked {
                area: None,
                cursor: false,
            }),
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
            (
                Unanswered::Taken(capture::Error::Oversized {
                    width: 16_385,
                    height: 1,
                    most: 16_384,
                }),
                LIMITS_EXCEEDED,
            ),
            (
                Unanswered::Taken(capture::Error::TooManyPixels {
                    width: 601,
                    height: 13_801,
                    most: capture::LEAST_PIXEL_BUDGET,
                }),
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

    /// Verifies: REQ-COMPOSITOR-8. Technique: partition -- a signal naming
    /// a name, one whose first argument is no text, and one with none; a
    /// thread not started. Oracle: specification.
    #[test]
    fn a_leaving_is_read_from_the_name_alone_and_a_thread_not_started_is_a_failure() {
        let signal = |body: Vec<atomos_dbus::value::Value>| {
            Message::signal(BUS_PATH, BUS, NAME_OWNER_CHANGED)
                .and_then(|signal| signal.with_body(body))
                .expect("a signal")
        };
        let text = |text: &str| atomos_dbus::value::Value::String(text.to_owned());
        assert_eq!(
            left(&signal(vec![text(":1.5"), text(":1.5"), text("")])),
            Some(":1.5".to_owned())
        );
        assert_eq!(
            left(&signal(vec![atomos_dbus::value::Value::Uint32(5)])),
            None
        );
        assert_eq!(left(&signal(Vec::new())), None);
        let error = std::io::Error::other("no thread");
        let why = format!("the streams' thread could not be started: {}", said(&error));
        assert_eq!(not_started(&error), (FAILED, why));
    }

    /// Verifies: REQ-COMPOSITOR-8. Technique: boundary -- one cast below
    /// the bound, and at it. Oracle: specification
    /// ([`crate::streams::MOST_STREAMS`]: no more streams at once).
    #[test]
    fn a_cast_more_than_the_streams_carry_is_refused_as_beyond_the_limits() {
        let most = crate::streams::MOST_STREAMS;
        assert_eq!(room(most - 1), Ok(()));
        assert_eq!(
            room(most),
            Err((LIMITS_EXCEEDED, format!("{most} streams run already")))
        );
    }
}
