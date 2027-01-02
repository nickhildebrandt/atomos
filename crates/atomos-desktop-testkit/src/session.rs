// SPDX-License-Identifier: Apache-2.0

//! Fakes of the services a desktop session's apps ask, on the display's
//! own session bus ([`crate::display`]): the session manager -- under
//! GNOME's name, which GTK asks an application's inhibitions of
//! (`gtk::Application::inhibit`) and the shell asks the session's end of,
//! and under atomos's own `de.ts13.atomos.Session1` -- and the
//! notification server. Each serves its interface's one description
//! ([`atomos_dbus::description`]), taken from the service's interface crate
//! -- `atomos-session-manager-interface`, `atomos-notifications-interface`
//! -- and reads the calls by that crate's readers: never a copy of their
//! signatures, and never GIO. A test reads back what each was asked -- the
//! session manager's requests in the order they came, each inhibition with
//! the cookie it was answered -- and which inhibitions the session manager
//! still holds; it makes the session manager serve the session's end of
//! GNOME's name or not ([`Ending`]), tells it what the machine can do
//! ([`Services::can`]), and makes it leave the bus and come back
//! ([`Services::leave`], [`Services::come_back`]).
//!
//! The fakes run on a thread, a connection and an event loop of their own
//! ([`atomos_dbus::dispatch`]): GTK asks the session manager synchronously,
//! which the test's main thread could not answer while it waits. They are
//! started once per process, on the first [`Services::get`], before the
//! application whose asking they answer is registered: GTK looks for the
//! session manager as the application starts up. Each call they answer is
//! announced to the default main context, where the test waits
//! ([`crate::wait::announce`]): no wait for what they were asked is woken
//! only by its bound ([`crate::wait`]).

use std::cell::RefCell;
use std::fmt::Write as _;
use std::num::NonZeroUsize;
use std::rc::Rc;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError, mpsc};
use std::time::Duration;

use atomos_dbus::address::{self, Bus};
use atomos_dbus::connection::{self, Connection};
use atomos_dbus::description::{self, Argument, Interface, Method, Object, Property};
use atomos_dbus::dispatch::{self, Dispatcher, Pending, Registration};
use atomos_dbus::message::Message;
use atomos_dbus::served::{self, Failure, Implementation, Outcome, Refusal};
use atomos_dbus::specified::{ACCESS_DENIED, BUS, BUS_PATH, INVALID_ARGS};
use atomos_dbus::value::{Array, Value};
use atomos_event_loop::{EventLoop, Received};
use atomos_notifications_interface::freedesktop;
use atomos_session_manager_interface::session::{self, Abilities, Ability};
use atomos_session_manager_interface::{Flags, Malformed, gnome};
use atomos_testkit::timeout::Timeout;

/// How long the fakes wait for the bus, and a test for the fakes.
const PATIENCE: Duration = Timeout::Answer.duration();

/// `RequestName`'s flag that asks for a name without a place in its queue
/// (`DBUS_NAME_FLAG_DO_NOT_QUEUE`).
const DO_NOT_QUEUE: u32 = 4;

/// The most asks of other threads the fakes' loop holds unread, eight:
/// each call of [`Services`] that asks the loop waits for its answer, and
/// the harness stops it once.
const ASKS: NonZeroUsize = NonZeroUsize::MIN.saturating_add(7);

/// What `GetServerInformation` answers: the fake's name, its vendor, its
/// version and the specification's.
const SERVER: [&str; 4] = [
    "atomos-desktop-testkit",
    "atomos",
    env!("CARGO_PKG_VERSION"),
    "1.2",
];

/// gnome-session's `Logout`: the first of the session's end's methods the
/// shell's power menu still asks of GNOME's name, which the session
/// manager's interface crate does not describe. They leave with
/// D-20261229-0227's move of the menu onto `de.ts13.atomos.Session1`
/// ([`session::DESCRIBED`]); until then the fake serves them, its
/// questions answered as `u` ([`Ending::Served`]).
const LOGOUT: Method = Method::new("Logout", &[Argument::new("mode", "u")], &[]);

/// gnome-session's `Shutdown`, leaving with D-20261229-0227's move.
const SHUTDOWN: Method = Method::new("Shutdown", &[], &[]);

/// gnome-session's `Reboot`, leaving with D-20261229-0227's move.
const REBOOT: Method = Method::new("Reboot", &[], &[]);

/// gnome-session's `Suspend`, leaving with D-20261229-0227's move.
const SUSPEND: Method = Method::new("Suspend", &[], &[]);

/// gnome-session's `CanShutdown`, leaving with D-20261229-0227's move.
const CAN_SHUTDOWN: Method = Method::new("CanShutdown", &[], &[Argument::new("availability", "u")]);

/// gnome-session's `CanReboot`, leaving with D-20261229-0227's move.
const CAN_REBOOT: Method = Method::new("CanReboot", &[], &[Argument::new("availability", "u")]);

/// gnome-session's `CanSuspend`, leaving with D-20261229-0227's move.
const CAN_SUSPEND: Method = Method::new("CanSuspend", &[], &[Argument::new("availability", "u")]);

/// The session manager's interface as the fake serves it at
/// [`gnome::PATH`]: the interface crate's three methods
/// ([`gnome::DESCRIBED`]), then the session's end's methods the shell's
/// power menu still asks of GNOME's name, which leave with
/// D-20261229-0227's move.
pub const SESSION_MANAGER: Interface = Interface::new(
    gnome::NAME,
    &[
        gnome::INHIBIT,
        gnome::UNINHIBIT,
        gnome::IS_INHIBITED,
        LOGOUT,
        SHUTDOWN,
        REBOOT,
        SUSPEND,
        CAN_SHUTDOWN,
        CAN_REBOOT,
        CAN_SUSPEND,
    ],
    &[],
    &[],
);

/// One of the session manager's inhibitions, as GTK asked for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Inhibition {
    /// The application's identifier.
    pub application: String,
    /// Why, in the application's words.
    pub why: String,
    /// What it holds off: GTK's `ApplicationInhibitFlags`, as bits.
    pub flags: u32,
}

/// How the fake session manager answers the inhibitions asked of it from
/// now on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Answer {
    /// It holds the inhibition and hands out its cookie.
    #[default]
    Held,
    /// It answers the cookie 0, holding nothing: GTK's answer where it
    /// could not inhibit, which an app takes for no hold.
    Unheld,
    /// It refuses with an error, as a session manager that cannot hold it
    /// does.
    Refused,
}

/// What the session manager was asked, in the order it came.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Request {
    /// An inhibition, and the cookie it was answered: 0 where it was not
    /// held, answered so ([`Answer::Unheld`]) or refused.
    Inhibit {
        /// The inhibition asked for.
        inhibition: Inhibition,
        /// The cookie answered.
        cookie: u32,
    },
    /// An inhibition given back, by its cookie.
    Uninhibit(u32),
}

/// How the fake session manager answers the session's end of GNOME's name
/// from now on; Session1's is served always.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Ending {
    /// It serves the inhibitions alone: each of the session's end's
    /// methods is refused as unknown, as a session manager without them
    /// refuses it -- `UnknownMethod`, in the words atomos-dbus refuses a
    /// method an interface does not have by.
    #[default]
    Unserved,
    /// It serves gnome-session main's methods, answering `CanSuspend` with
    /// `suspend`, `CanReboot` with `reboot` and `CanShutdown` with
    /// `shutdown` (gnome-session's `ActionAvailability`), and taking
    /// `Suspend`, `Logout`, `Reboot` and `Shutdown`.
    Served {
        /// What `CanSuspend` answers.
        suspend: u32,
        /// What `CanReboot` answers.
        reboot: u32,
        /// What `CanShutdown` answers.
        shutdown: u32,
    },
    /// It serves them, and logind refuses it every question whether an
    /// action may be taken, as logind refuses a caller other than root
    /// where no authority answers for it: `CanSuspend`, `CanReboot`,
    /// `CanShutdown` and `Suspend` refused with logind's `AccessDenied`,
    /// passed on as atomos's session manager passes it on; the rest taken.
    Refused,
}

/// What the fakes were asked, in order.
#[derive(Debug)]
struct Asked {
    /// How the session manager answers.
    answer: Answer,
    /// How the session manager answers the session's end of GNOME's name.
    ending: Ending,
    /// What Session1 answers `Abilities` with.
    abilities: Abilities,
    /// Each of the session's end's methods it was asked, with its
    /// parameters: GNOME's as `GVariant`'s text writes them,
    /// `Logout(uint32 0,)`; Session1's by their words,
    /// `End(logout, normal)`.
    ended: Vec<String>,
    /// What the session manager was asked, in order.
    requests: Vec<Request>,
    /// The inhibitions the session manager holds, by their cookies.
    held: Vec<(u32, Inhibition)>,
    /// The last cookie the session manager handed out.
    cookie: u32,
    /// Each notification: its summary and body.
    notified: Vec<(String, String)>,
    /// The id the notification server handed out last.
    notice: u32,
}

impl Default for Asked {
    fn default() -> Self {
        Self {
            answer: Answer::default(),
            ending: Ending::default(),
            abilities: everything(),
            ended: Vec::new(),
            requests: Vec::new(),
            held: Vec::new(),
            cookie: 0,
            notified: Vec::new(),
            notice: 0,
        }
    }
}

impl Asked {
    /// The session manager asked for `inhibition`: the cookie it answers,
    /// as [`Asked::answer`] says, or `None` where it refuses.
    fn inhibit(&mut self, inhibition: Inhibition) -> Option<u32> {
        let cookie = match self.answer {
            Answer::Held => {
                self.cookie += 1;
                self.held.push((self.cookie, inhibition.clone()));
                self.cookie
            }
            Answer::Unheld | Answer::Refused => 0,
        };
        self.requests.push(Request::Inhibit { inhibition, cookie });
        (self.answer != Answer::Refused).then_some(cookie)
    }

    /// The session manager asked to give back the inhibition of `cookie`:
    /// whether it held one.
    fn uninhibit(&mut self, cookie: u32) -> bool {
        let before = self.held.len();
        self.held.retain(|(held, _)| *held != cookie);
        self.requests.push(Request::Uninhibit(cookie));
        self.held.len() < before
    }

    /// Whether an inhibition the session manager holds holds off any of
    /// `flags`.
    fn inhibits(&self, flags: Flags) -> bool {
        self.held
            .iter()
            .any(|(_, held)| Flags::of(held.flags).is_some_and(|holding| holding.meets(flags)))
    }

    /// The inhibitions the session manager holds, as Session1's
    /// `Inhibitions` lists them: each by its cookie, of no unit the fake
    /// could tell, holding off what it asked to.
    fn inhibitions(&self) -> Vec<session::Inhibition> {
        self.held
            .iter()
            .map(|(cookie, held)| {
                let flags = Flags::of(held.flags).unwrap_or(Flags::NONE);
                session::Inhibition {
                    id: *cookie,
                    unit: String::new(),
                    application: held.application.clone(),
                    reason: held.why.clone(),
                    asked: flags,
                    holding: flags,
                }
            })
            .collect()
    }
}

/// What the machine can do as the fake answers it until told otherwise:
/// everything.
const fn everything() -> Abilities {
    Abilities {
        power_off: Ability::Available,
        restart: Ability::Available,
        suspend: Ability::Available,
    }
}

/// Why the fakes could not be served, or could not do what a test asked.
#[derive(Debug, Clone, thiserror::Error)]
pub enum Error {
    /// The process's environment names no session bus.
    #[error("the display's session bus is named nowhere in the process's environment")]
    Unaddressed(#[source] address::Unnamed),
    /// A connection to the display's session bus, or a name on it, could
    /// not be had.
    #[error("the session's fakes could not be served on the display's buses")]
    Unserved(#[source] Arc<connection::Error>),
    /// Their event loop, or what other threads ask it by, could not be
    /// made.
    #[error("the session's fakes' loop could not be made")]
    Unlooped(#[source] Arc<atomos_event_loop::Error>),
    /// A description of theirs breaks a rule of the introspection data.
    #[error("a description of the session's fakes describes no object that may be served")]
    Undescribed(#[source] description::Error),
    /// Their connection could not be driven by their loop, or an object of
    /// theirs not served on it.
    #[error("the session's fakes could not be served on their loop")]
    Undispatched(#[source] Arc<dispatch::Refused>),
    /// The bus did not hand the session manager's name over, or take it
    /// back: it refused, or did not answer in time.
    #[error("the bus did not hand the session manager's name over or take it back")]
    Named(#[source] Arc<connection::Error>),
    /// They did not say they serve in an answer's time.
    #[error("the session's fakes did not say they serve in an answer's time")]
    Silent(#[source] mpsc::RecvTimeoutError),
    /// They did not hand on the bus's answer about the session manager's
    /// name in an answer's time, or took the ask no more: their loop has
    /// ended, or holds as many asks unread as it takes.
    #[error("the session's fakes did not hand on the bus's answer in an answer's time")]
    Unanswered(#[source] mpsc::RecvTimeoutError),
}

/// The fakes of a test's process.
#[derive(Debug, Clone)]
pub struct Services {
    asked: Arc<Mutex<Asked>>,
    serving: Arc<Serving>,
}

/// What the fakes' loop is asked by another thread.
#[derive(Debug)]
enum Ask {
    /// The session manager's name given back to the bus, the bus's answer
    /// handed to the sender.
    Leave(mpsc::Sender<Result<(), Error>>),
    /// The session manager's name asked of the bus again, the bus's answer
    /// handed to the sender.
    ComeBack(mpsc::Sender<Result<(), Error>>),
    /// The loop stopped: the fakes end.
    Stop,
}

/// What the fakes' thread says as they serve: what their loop is asked
/// by, or why they do not serve.
type Started = Result<atomos_event_loop::Sender<Ask>, Error>;

/// The fakes' loop, what it is asked by, and their objects' registrations,
/// which serve while they are held.
type SetUp = (
    EventLoop<()>,
    atomos_event_loop::Sender<Ask>,
    Vec<Registration>,
);

/// What asks the fakes' loop -- which [`ended`] stops --, and the channel
/// their thread said it serves on: it disconnects as the thread's work has
/// ended.
#[derive(Debug)]
struct Serving {
    asks: atomos_event_loop::Sender<Ask>,
    started: Mutex<mpsc::Receiver<Started>>,
}

/// The fakes of the process, once started.
static SERVICES: OnceLock<Result<Services, Error>> = OnceLock::new();

impl Services {
    /// The fakes, started on the first call of the process and stopped by
    /// the harness as its tests have run.
    ///
    /// # Errors
    ///
    /// [`Error`] where they could not be served on the display's buses, or
    /// did not say so in an answer's time: every later call says the same.
    pub fn get() -> Result<Self, Error> {
        SERVICES.get_or_init(Self::started).clone()
    }

    /// Starts the fakes on a thread of their own, and returns once they
    /// serve.
    fn started() -> Result<Self, Error> {
        let asked = Arc::new(Mutex::new(Asked::default()));
        let (ready, started) = mpsc::channel();
        // The thread keeps `ready` until its work has ended.
        std::thread::spawn({
            let asked = Arc::clone(&asked);
            move || serve(&asked, &ready)
        });
        let asks = started.recv_timeout(PATIENCE).map_err(Error::Silent)??;
        Ok(Self {
            asked,
            serving: Arc::new(Serving {
                asks,
                started: Mutex::new(started),
            }),
        })
    }

    /// What the fakes were asked, locked.
    fn asked(&self) -> MutexGuard<'_, Asked> {
        locked(&self.asked)
    }

    /// Makes the session manager answer the inhibitions asked from now on
    /// as `answer` says.
    pub fn answer(&self, answer: Answer) {
        self.asked().answer = answer;
    }

    /// What the session manager was asked since the last
    /// [`Services::forget`], in the order it came.
    #[must_use]
    pub fn requests(&self) -> Vec<Request> {
        self.asked().requests.clone()
    }

    /// Every inhibition the session manager was asked for since the last
    /// [`Services::forget`], held, refused or given back since.
    #[must_use]
    pub fn inhibited(&self) -> Vec<Inhibition> {
        self.asked()
            .requests
            .iter()
            .filter_map(|request| match request {
                Request::Inhibit { inhibition, .. } => Some(inhibition.clone()),
                Request::Uninhibit(_) => None,
            })
            .collect()
    }

    /// The inhibitions the session manager holds now: asked for, held, and
    /// not given back.
    #[must_use]
    pub fn held(&self) -> Vec<Inhibition> {
        self.asked()
            .held
            .iter()
            .map(|(_, inhibition)| inhibition.clone())
            .collect()
    }

    /// The session manager's cookies given back since the last
    /// [`Services::forget`].
    #[must_use]
    pub fn uninhibited(&self) -> Vec<u32> {
        self.asked()
            .requests
            .iter()
            .filter_map(|request| match request {
                Request::Uninhibit(cookie) => Some(*cookie),
                Request::Inhibit { .. } => None,
            })
            .collect()
    }

    /// Makes the session manager answer the session's end of GNOME's name
    /// from now on as `ending` says.
    pub fn end(&self, ending: Ending) {
        self.asked().ending = ending;
    }

    /// Makes Session1 answer `Abilities` from now on with `abilities`:
    /// what the machine can do.
    pub fn can(&self, abilities: Abilities) {
        self.asked().abilities = abilities;
    }

    /// Each of the session's end's methods the session manager was asked
    /// since the last [`Services::forget`], with its parameters, served or
    /// not: GNOME's as `GVariant`'s text writes them, `CanShutdown()`,
    /// `Logout(uint32 0,)`; Session1's by their words,
    /// `End(logout, normal)`, `Suspend()`, `AnswerEnd(3, true)`.
    #[must_use]
    pub fn asked_to_end(&self) -> Vec<String> {
        self.asked().ended.clone()
    }

    /// The session manager leaves the bus: its name loses its owner, as a
    /// session manager's that ended.
    ///
    /// # Errors
    ///
    /// [`Error::Named`] for the bus's refusal to take the name back, and
    /// [`Error::Unanswered`].
    pub fn leave(&self) -> Result<(), Error> {
        self.named(Ask::Leave)
    }

    /// The session manager comes back on the bus: its name owned again;
    /// nothing where it is there.
    ///
    /// # Errors
    ///
    /// [`Error::Named`] for the bus's refusal to hand the name over, and
    /// [`Error::Unanswered`].
    pub fn come_back(&self) -> Result<(), Error> {
        self.named(Ask::ComeBack)
    }

    /// The session manager's name asked of the bus by the fakes' loop, on
    /// their connection, as the ask `asking` makes says: the bus's answer.
    fn named(&self, asking: fn(mpsc::Sender<Result<(), Error>>) -> Ask) -> Result<(), Error> {
        let (answered, answer) = mpsc::channel();
        // An ask the loop refused is dropped here, its answer's sender with
        // it: the wait below ends at once, disconnected.
        let _ = self.serving.asks.send(asking(answered));
        answer.recv_timeout(PATIENCE).map_err(Error::Unanswered)?
    }

    /// The cookie the session manager handed out last.
    #[must_use]
    pub fn cookie(&self) -> u32 {
        self.asked().cookie
    }

    /// The notifications sent since the last [`Services::forget`]: each
    /// one's summary and body.
    #[must_use]
    pub fn notified(&self) -> Vec<(String, String)> {
        self.asked().notified.clone()
    }

    /// Forgets what was asked -- not what the session manager still holds,
    /// nor whether it is on the bus -- and makes it answer as it does by
    /// default: a test starts afresh.
    pub fn forget(&self) {
        let mut asked = self.asked();
        asked.answer = Answer::default();
        asked.ending = Ending::default();
        asked.abilities = everything();
        asked.ended.clear();
        asked.requests.clear();
        asked.notified.clear();
    }
}

/// What the fakes were asked, locked: a fake's thread that panicked left
/// it as it was.
fn locked(asked: &Mutex<Asked>) -> MutexGuard<'_, Asked> {
    asked.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Serves the fakes on a connection and an event loop of this thread's
/// own, says whether they serve, and runs their loop until it is stopped.
fn serve(asked: &Arc<Mutex<Asked>>, ready: &mpsc::Sender<Started>) {
    let set = set_up(asked);
    let _ = ready.send(
        set.as_ref()
            .map(|(_, asks, _)| asks.clone())
            .map_err(Clone::clone),
    );
    set.into_iter().for_each(run);
}

/// Runs the fakes' loop, their objects served while it runs, until it is
/// stopped.
fn run((mut event_loop, _, _serving): SetUp) {
    // A loop that fails ends the fakes: an ask of them after it goes
    // unanswered, which its own bound says.
    let _ = event_loop.run(&mut (), |()| None);
}

/// Stops the fakes where the process started them, and waits until their
/// thread has ended: the harness's child, as its tests have run, so that no
/// thread of the fakes outlives the tests.
pub(crate) fn ended() {
    if let Some(Ok(services)) = SERVICES.get() {
        // Refused only where the loop has ended already.
        let _ = services.serving.asks.send(Ask::Stop);
        // Nothing more is sent: the channel disconnects as the thread's
        // work has ended, at once where an earlier call waited for it.
        let _ = locked_started(&services.serving).recv_timeout(PATIENCE);
    }
}

/// The channel the fakes' thread said it serves on, locked.
fn locked_started(serving: &Serving) -> MutexGuard<'_, mpsc::Receiver<Started>> {
    serving
        .started
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
}

/// The fakes' event loop; their connection to the display's session bus,
/// each name taken, driven by it, each object served from its description
/// -- the registrations, which serve while they are held --; and what
/// other threads ask the loop by.
fn set_up(asked: &Arc<Mutex<Asked>>) -> Result<SetUp, Error> {
    let event_loop = EventLoop::new()
        .map_err(Arc::new)
        .map_err(Error::Unlooped)?;
    let address = address::of_the_process(Bus::Session).map_err(Error::Unaddressed)?;
    let mut connection = Connection::open(&address, PATIENCE)
        .map_err(Arc::new)
        .map_err(Error::Unserved)?;
    // The calls that come before the loop runs wait on the connection.
    for name in [gnome::NAME, session::NAME, freedesktop::NAME] {
        connection
            .request_name(name, DO_NOT_QUEUE, PATIENCE)
            .map_err(Arc::new)
            .map_err(Error::Unserved)?;
    }
    let handle = event_loop.handle();
    let stop = event_loop.stop();
    // The bus gone, the fakes end with it.
    let ending = stop.clone();
    let bus = Dispatcher::on_bus(connection, &handle, move |_| ending.stop())
        .map_err(Arc::new)
        .map_err(Error::Undispatched)?;
    let fakes: Rc<RefCell<dyn Implementation>> = Rc::new(RefCell::new(Fakes {
        asked: Arc::clone(asked),
        bus: bus.clone(),
    }));
    let mut serving = Vec::new();
    for (path, interface) in [
        (gnome::PATH, &SESSION_MANAGER),
        (session::PATH, &session::DESCRIBED),
        (freedesktop::PATH, &freedesktop::DESCRIBED),
    ] {
        let object = Object::new(&[interface]).map_err(Error::Undescribed)?;
        let served = bus
            .serve(path, Rc::new(object), Rc::clone(&fakes))
            .map_err(Arc::new)
            .map_err(Error::Undispatched)?;
        serving.push(served);
    }
    let (asks, asked_of_the_loop) = atomos_event_loop::channel(ASKS)
        .map_err(Arc::new)
        .map_err(Error::Unlooped)?;
    handle
        .insert_source(asked_of_the_loop, move |received, ()| match received {
            Received::Value(Ask::Leave(answered)) => {
                asked_of_the_bus(
                    &bus,
                    "ReleaseName",
                    vec![gnome::NAME.word().into()],
                    &answered,
                );
            }
            Received::Value(Ask::ComeBack(answered)) => asked_of_the_bus(
                &bus,
                "RequestName",
                vec![gnome::NAME.word().into(), DO_NOT_QUEUE.into()],
                &answered,
            ),
            Received::Value(Ask::Stop) | Received::Closed => stop.stop(),
        })
        .map_err(Arc::new)
        .map_err(Error::Unlooped)?;
    Ok((event_loop, asks, serving))
}

/// The bus's own method `member` -- `RequestName` or `ReleaseName` --
/// asked with `arguments` on the fakes' connection `bus`, the bus's answer
/// handed to `answered` once it comes.
fn asked_of_the_bus(
    bus: &Dispatcher,
    member: &str,
    arguments: Vec<Value>,
    answered: &mpsc::Sender<Result<(), Error>>,
) {
    let told = answered.clone();
    // Made of the bus's own names and the fakes' constant values, and
    // refused by the connection only where it has ended, which ends the
    // fakes' loop: the ask dropped with its call, the asker's wait ends at
    // once, disconnected ([`Error::Unanswered`]).
    let sent = Message::method_call(BUS_PATH, member)
        .and_then(|call| call.with_interface(BUS))
        .and_then(|call| call.with_destination(BUS.word()))
        .and_then(|call| call.with_body(arguments))
        .ok()
        .and_then(|call| {
            bus.call(call, PATIENCE, move |answer| {
                // The asker gone, nobody is left to tell.
                let _ = told.send(answer.map(drop).map_err(Arc::new).map_err(Error::Named));
            })
            .ok()
        });
    sent.into_iter().for_each(Pending::detach);
}

/// The fakes' objects -- the session manager's two and the notification
/// server's --, served from their descriptions, writing what they are
/// asked into `asked`.
#[derive(Debug)]
struct Fakes {
    asked: Arc<Mutex<Asked>>,
    /// Their connection, which Session1's `PropertiesChanged` of
    /// `Inhibitions` is sent on.
    bus: Dispatcher,
}

impl Implementation for Fakes {
    fn call(
        &mut self,
        interface: &'static Interface,
        method: &'static Method,
        call: &Message,
    ) -> Outcome {
        // Of the method's signature: the crate held them to it.
        let arguments = call.body().unwrap_or_default();
        let mut asked = locked(&self.asked);
        let held = asked.held.len();
        let outcome = if *interface == session::DESCRIBED {
            session_answer(&mut asked, method, arguments)
        } else if *interface == freedesktop::DESCRIBED {
            notification_answer(&mut asked, method, arguments)
        } else {
            session_manager_answer(&mut asked, interface, method, arguments)
        };
        // An inhibition is held or given back by one call at most.
        let changed = (asked.held.len() != held).then(|| listed(&asked));
        drop(asked);
        if let Some(inhibitions) = changed {
            // Made of the description's names and a value of its type, and
            // refused by the connection only where it ended.
            let changed = served::changed(
                session::PATH,
                &session::DESCRIBED,
                &[(&session::INHIBITIONS, inhibitions)],
                &[],
            );
            let _ = changed.map(|signal| self.bus.send(signal));
        }
        // What a test waits for on its main context changed here, on the
        // fakes' own.
        crate::wait::announce();
        outcome
    }

    fn property(&self, _: &'static Interface, _: &'static Property) -> Value {
        // Session1's `Inhibitions` is the one property the fakes describe.
        listed(&locked(&self.asked))
    }
}

/// What Session1's `Inhibitions` is now, of the inhibitions `asked` holds.
fn listed(asked: &Asked) -> Value {
    // Refused never: every inhibition's value is of one type. Were it, the
    // value of another type would be said to the caller as the object's
    // failure (`served::Error::Mistyped`), and no signal sent.
    session::inhibitions(&asked.inhibitions()).map_or(Value::Boolean(false), Value::from)
}

/// GNOME's `method`, of the session manager's `interface`, with
/// `arguments`, answered and written down: an inhibition asked for, given
/// back or asked after, or else one of the session's end's methods
/// ([`ending`]).
fn session_manager_answer(
    asked: &mut Asked,
    interface: &'static Interface,
    method: &'static Method,
    arguments: &[Value],
) -> Outcome {
    match *method {
        inhibit if inhibit == gnome::INHIBIT => inhibited(asked, interface, method, arguments),
        uninhibit if uninhibit == gnome::UNINHIBIT => match arguments {
            [Value::Uint32(cookie)] if asked.uninhibit(*cookie) => Outcome::Returned(Vec::new()),
            // As the session manager refuses a cookie it holds no
            // inhibition of.
            [Value::Uint32(cookie)] => Outcome::Failed(Failure::new(
                gnome::GENERAL_ERROR,
                format!("no inhibition has the cookie {cookie}"),
            )),
            _ => Outcome::Failed(invalid(interface, method)),
        },
        is_inhibited if is_inhibited == gnome::IS_INHIBITED => match arguments {
            [Value::Uint32(bits)] => match Flags::of(*bits) {
                Some(flags) => Outcome::Returned(vec![asked.inhibits(flags).into()]),
                // As the session manager refuses flags that name nothing.
                None => Outcome::Failed(invalid(interface, method)),
            },
            _ => Outcome::Failed(invalid(interface, method)),
        },
        _ => ending(asked, interface, method, arguments),
    }
}

/// `Inhibit(app_id, toplevel_xid, reason, flags)`, read by the interface
/// crate's reader and answered as [`Asked::answer`] says: a cookie, or a
/// refusal.
fn inhibited(
    asked: &mut Asked,
    interface: &'static Interface,
    method: &'static Method,
    arguments: &[Value],
) -> Outcome {
    let inhibit = match gnome::Inhibit::read(arguments) {
        Ok(inhibit) => inhibit,
        // As the session manager refuses flags that name nothing an
        // inhibition holds off.
        Err(Malformed::Flags(bits)) => {
            return Outcome::Failed(Failure::new(
                gnome::GENERAL_ERROR,
                format!("the flags {bits:#x} name nothing an inhibition holds off"),
            ));
        }
        Err(_) => return Outcome::Failed(invalid(interface, method)),
    };
    let inhibition = Inhibition {
        application: inhibit.application,
        why: inhibit.reason,
        flags: inhibit.flags.bits(),
    };
    match asked.inhibit(inhibition) {
        Some(cookie) => Outcome::Returned(vec![cookie.into()]),
        None => Outcome::Failed(Failure::new(ACCESS_DENIED, "the session cannot hold it")),
    }
}

/// The refusal of `method`'s arguments, as the session manager says it.
fn invalid(interface: &'static Interface, method: &'static Method) -> Failure {
    let refusal = Refusal::invalid_arguments(interface, method);
    Failure::new(refusal.name(), refusal.text())
}

/// One of the session's end's methods of GNOME's name, `method` of
/// `interface` with `arguments`, written down and answered as
/// [`Asked::ending`] says. The fake serves one description throughout,
/// these methods in it, so that a test may change [`Ending`] while the
/// fake runs: unserved, a method is refused as atomos-dbus refuses one an
/// interface does not have, its name `UnknownMethod` and its text the
/// same, which is what a caller sees of a session manager without it.
fn ending(
    asked: &mut Asked,
    interface: &'static Interface,
    method: &'static Method,
    arguments: &[Value],
) -> Outcome {
    asked.ended.push(written(method, arguments));
    match asked.ending {
        Ending::Unserved => {
            let refusal = Refusal::unknown_method(interface);
            Outcome::Failed(Failure::new(refusal.name(), refusal.text()))
        }
        Ending::Refused if [CAN_SUSPEND, CAN_REBOOT, CAN_SHUTDOWN, SUSPEND].contains(method) => {
            Outcome::Failed(Failure::new(ACCESS_DENIED, "Permission denied"))
        }
        Ending::Served { suspend, .. } if *method == CAN_SUSPEND => {
            Outcome::Returned(vec![suspend.into()])
        }
        Ending::Served { reboot, .. } if *method == CAN_REBOOT => {
            Outcome::Returned(vec![reboot.into()])
        }
        Ending::Served { shutdown, .. } if *method == CAN_SHUTDOWN => {
            Outcome::Returned(vec![shutdown.into()])
        }
        Ending::Served { .. } | Ending::Refused => Outcome::Returned(Vec::new()),
    }
}

/// One of the session's end's methods of GNOME's name, `method` with
/// `arguments`, as [`Asked::ended`] writes it: `GVariant`'s text of its
/// arguments, which the shell's tests read -- `CanShutdown()`,
/// `Logout(uint32 0,)`; such a method takes one `u` at most.
fn written(method: &Method, arguments: &[Value]) -> String {
    let words =
        arguments
            .iter()
            .filter_map(Value::uint32)
            .fold(String::new(), |mut words, value| {
                // Writing to a string never fails.
                let _ = write!(words, "uint32 {value},");
                words
            });
    format!("{}({words})", method.name())
}

/// Session1's `method`, with `arguments`, answered: the session's end, the
/// suspend and the answer to the end's question written down, as
/// [`Asked::ended`] writes them, and what the machine can do answered as
/// the test told it.
fn session_answer(asked: &mut Asked, method: &'static Method, arguments: &[Value]) -> Outcome {
    match *method {
        end if end == session::END => match session::read_end(arguments) {
            Ok((kind, mode)) => {
                asked
                    .ended
                    .push(format!("{}({}, {})", end.name(), kind.word(), mode.word()));
                Outcome::Returned(Vec::new())
            }
            Err(_) => Outcome::Failed(Failure::new(
                INVALID_ARGS,
                "End takes an end and a mode in the interface's words",
            )),
        },
        abilities if abilities == session::ABILITIES => Outcome::Returned(asked.abilities.values()),
        answer if answer == session::ANSWER_END => {
            if let [Value::Uint32(question), Value::Boolean(end)] = arguments {
                asked
                    .ended
                    .push(format!("{}({question}, {end})", answer.name()));
            }
            Outcome::Returned(Vec::new())
        }
        // `Suspend`, the one method left.
        suspend => {
            asked.ended.push(format!("{}()", suspend.name()));
            Outcome::Returned(Vec::new())
        }
    }
}

/// The notification server's `method`, with `arguments`, answered: a
/// notification read by the interface crate's reader, written down and
/// answered with an id of its own; no capability; the server's words; and
/// a close taken, as nothing is shown.
fn notification_answer(asked: &mut Asked, method: &'static Method, arguments: &[Value]) -> Outcome {
    match *method {
        notify if notify == freedesktop::NOTIFY => match freedesktop::Notify::read(arguments) {
            Ok(notice) => {
                asked.notice += 1;
                asked.notified.push((notice.summary, notice.body));
                Outcome::Returned(vec![asked.notice.into()])
            }
            Err(_) => Outcome::Failed(Failure::new(
                INVALID_ARGS,
                "Notify takes a notification as the specification writes it",
            )),
        },
        capabilities if capabilities == freedesktop::GET_CAPABILITIES => {
            Outcome::Returned(vec![Array::of_strings(Vec::new()).into()])
        }
        information if information == freedesktop::GET_SERVER_INFORMATION => {
            Outcome::Returned(SERVER.into_iter().map(Value::from).collect())
        }
        // `CloseNotification`.
        _ => Outcome::Returned(Vec::new()),
    }
}

#[cfg(test)]
mod tests {
    use std::error::Error as _;
    use std::sync::{Arc, mpsc};

    use atomos_dbus::connection;
    use atomos_dbus::description::{Method, Object};
    use atomos_dbus::served::Outcome;
    use atomos_dbus::specified::{ACCESS_DENIED, INVALID_ARGS, UNKNOWN_METHOD};
    use atomos_dbus::value::Value;
    use atomos_notifications_interface::freedesktop;
    use atomos_session_manager_interface::{Flags, gnome, session};

    use super::{
        Answer, Asked, CAN_REBOOT, CAN_SHUTDOWN, CAN_SUSPEND, Ending, Error, Inhibition, LOGOUT,
        REBOOT, Request, SESSION_MANAGER, SUSPEND, everything, notification_answer, session_answer,
        session_manager_answer, written,
    };

    fn asked_by(application: &str) -> Inhibition {
        Inhibition {
            application: application.to_owned(),
            why: String::from("Unsaved"),
            flags: 1,
        }
    }

    #[test]
    fn the_session_manager_answers_each_inhibition_as_told_and_records_every_request_in_order() {
        let mut asked = Asked::default();
        assert_eq!(asked.inhibit(asked_by("held")), Some(1));
        asked.answer = Answer::Unheld;
        assert_eq!(asked.inhibit(asked_by("unheld")), Some(0));
        asked.answer = Answer::Refused;
        assert_eq!(asked.inhibit(asked_by("refused")), None);
        asked.answer = Answer::Held;
        assert_eq!(asked.inhibit(asked_by("again")), Some(2));
        asked.uninhibit(1);
        assert_eq!(
            asked.requests,
            [
                Request::Inhibit {
                    inhibition: asked_by("held"),
                    cookie: 1
                },
                Request::Inhibit {
                    inhibition: asked_by("unheld"),
                    cookie: 0
                },
                Request::Inhibit {
                    inhibition: asked_by("refused"),
                    cookie: 0
                },
                Request::Inhibit {
                    inhibition: asked_by("again"),
                    cookie: 2
                },
                Request::Uninhibit(1),
            ]
        );
        assert_eq!(asked.held, [(2, asked_by("again"))]);
        assert_eq!(asked.cookie, 2);
        // What it holds, asked after and listed as Session1 lists it.
        assert!(asked.inhibits(Flags::LOGOUT.union(Flags::IDLE)));
        assert!(!asked.inhibits(Flags::IDLE));
        assert_eq!(
            asked.inhibitions(),
            [session::Inhibition {
                id: 2,
                unit: String::new(),
                application: "again".to_owned(),
                reason: "Unsaved".to_owned(),
                asked: Flags::LOGOUT,
                holding: Flags::LOGOUT,
            }]
        );
        assert_eq!(asked.abilities, everything());
    }

    /// What the session manager answered `method` with, of no arguments
    /// but `arguments`: its values, or the failure's name.
    fn answered(
        asked: &mut Asked,
        method: &'static Method,
        arguments: &[Value],
    ) -> Result<Vec<Value>, String> {
        match session_manager_answer(asked, &SESSION_MANAGER, method, arguments) {
            Outcome::Returned(values) => Ok(values),
            Outcome::Failed(failure) => Err(failure.name().word().to_owned()),
            Outcome::Later => panic!("{} answered later", method.name()),
        }
    }

    #[test]
    fn the_session_s_end_is_refused_as_no_method_until_served_and_then_answered_as_told() {
        // Technique: decision table, each ending against a question, an
        // action and a refused action. Oracle: gnome-session's
        // ActionAvailability, logind's AccessDenied, and atomos-dbus's
        // refusal of a method an interface does not have.
        let mut asked = Asked::default();
        let unknown = Err(UNKNOWN_METHOD.word().to_owned());
        assert_eq!(answered(&mut asked, &CAN_SHUTDOWN, &[]), unknown);
        assert_eq!(answered(&mut asked, &LOGOUT, &[0_u32.into()]), unknown);
        asked.ending = Ending::Served {
            suspend: 1,
            reboot: 2,
            shutdown: 3,
        };
        assert_eq!(
            answered(&mut asked, &CAN_SUSPEND, &[]),
            Ok(vec![Value::Uint32(1)])
        );
        assert_eq!(
            answered(&mut asked, &CAN_REBOOT, &[]),
            Ok(vec![Value::Uint32(2)])
        );
        assert_eq!(
            answered(&mut asked, &CAN_SHUTDOWN, &[]),
            Ok(vec![Value::Uint32(3)])
        );
        assert_eq!(answered(&mut asked, &SUSPEND, &[]), Ok(Vec::new()));
        asked.ending = Ending::Refused;
        let denied = Err(ACCESS_DENIED.word().to_owned());
        assert_eq!(answered(&mut asked, &CAN_REBOOT, &[]), denied);
        assert_eq!(answered(&mut asked, &SUSPEND, &[]), denied);
        assert_eq!(answered(&mut asked, &REBOOT, &[]), Ok(Vec::new()));
        assert_eq!(
            asked.ended,
            [
                "CanShutdown()",
                "Logout(uint32 0,)",
                "CanSuspend()",
                "CanReboot()",
                "CanShutdown()",
                "Suspend()",
                "CanReboot()",
                "Suspend()",
                "Reboot()",
            ]
        );
        assert_eq!(written(&LOGOUT, &[7_u32.into()]), "Logout(uint32 7,)");
        // An inhibition of no flags GTK defines, one asked after, and one
        // given back that nobody holds: refused as the session manager
        // refuses them.
        let none = ["app".into(), 0_u32.into(), "why".into(), 0_u32.into()];
        assert_eq!(
            answered(&mut asked, &gnome::INHIBIT, &none),
            Err(gnome::GENERAL_ERROR.word().to_owned())
        );
        assert_eq!(
            answered(&mut asked, &gnome::IS_INHIBITED, &[0_u32.into()]),
            Err(INVALID_ARGS.word().to_owned())
        );
        assert_eq!(
            answered(&mut asked, &gnome::IS_INHIBITED, &[1_u32.into()]),
            Ok(vec![Value::Boolean(false)])
        );
        assert_eq!(asked.requests, []);
        assert_eq!(
            answered(&mut asked, &gnome::UNINHIBIT, &[9_u32.into()]),
            Err(gnome::GENERAL_ERROR.word().to_owned())
        );
        assert_eq!(asked.requests, [Request::Uninhibit(9)]);
    }

    /// Verifies: M3.418. Technique: partition, each method's arguments of
    /// another signature than its description's. Oracle: specification --
    /// atomos-dbus's `InvalidArgs`, which a caller of the real services
    /// sees for them, and nothing written down.
    #[test]
    fn arguments_of_another_signature_are_refused_as_invalid_and_written_down_nowhere() {
        let mut asked = Asked::default();
        let other = [Value::from("other")];
        let invalid = Err(INVALID_ARGS.word().to_owned());
        for method in [&gnome::INHIBIT, &gnome::UNINHIBIT, &gnome::IS_INHIBITED] {
            assert_eq!(
                answered(&mut asked, method, &other),
                invalid,
                "{}",
                method.name()
            );
        }
        let failed = |outcome| match outcome {
            Outcome::Failed(failure) => Err(failure.name().word().to_owned()),
            Outcome::Returned(values) => Ok(values),
            Outcome::Later => Err(String::from("later")),
        };
        assert_eq!(
            failed(session_answer(&mut asked, &session::END, &other)),
            invalid
        );
        assert_eq!(
            failed(notification_answer(
                &mut asked,
                &freedesktop::NOTIFY,
                &other
            )),
            invalid
        );
        // What the session manager's question is answered with is taken
        // whatever it is: nothing of it is written down.
        assert_eq!(
            failed(session_answer(&mut asked, &session::ANSWER_END, &other)),
            Ok(Vec::new())
        );
        assert_eq!(asked.requests, []);
        assert!(asked.ended.is_empty(), "{:?}", asked.ended);
        assert_eq!(asked.notified, []);
    }

    #[test]
    fn the_session_manager_serves_gnome_s_three_methods_as_described_and_then_the_end_s() {
        // Technique: example. Oracle: the interface crate's description,
        // and gnome-session's org.gnome.SessionManager.xml for the rest.
        let object = Object::new(&[&SESSION_MANAGER])
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert!(object.document().contains("<method name=\"CanShutdown\">"));
        assert_eq!(SESSION_MANAGER.name(), gnome::NAME);
        let (described, ending) = SESSION_MANAGER
            .methods()
            .split_at(gnome::DESCRIBED.methods().len());
        assert_eq!(described, gnome::DESCRIBED.methods());
        assert_eq!(ending.len(), 7);
        assert!(
            ending
                .iter()
                .all(|method| gnome::DESCRIBED.method(method.name()).is_none())
        );
    }

    #[test]
    fn a_failure_says_what_failed_with_its_cause() {
        let unserved = Error::Unserved(Arc::new(connection::Error::Closed));
        assert_eq!(
            atomos_error::said(&unserved),
            "the session's fakes could not be served on the display's buses: the bus closed the \
             connection"
        );
        let silent = Error::Silent(mpsc::RecvTimeoutError::Timeout);
        assert!(silent.source().is_some());
        assert!(
            atomos_error::said(&silent)
                .starts_with("the session's fakes did not say they serve in an answer's time: ")
        );
        let named = Error::Named(Arc::new(connection::Error::Refused {
            name: "org.freedesktop.DBus.Error.AccessDenied".to_owned(),
            text: "not yours".to_owned(),
        }));
        assert!(
            atomos_error::said(&named).starts_with(
                "the bus did not hand the session manager's name over or take it back: "
            )
        );
    }
}
