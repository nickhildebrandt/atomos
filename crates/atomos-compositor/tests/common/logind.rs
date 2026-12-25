// SPDX-License-Identifier: GPL-3.0-or-later

//! A logind of the test's own on a bus of the test's own -- a system bus of
//! atomos's own broker (`atomos_testkit::bus`), whose policy lets logind's
//! name be owned by the test alone, as an image's lets it be logind's --
//! and a connection on a thread of the test that holds logind's name and
//! answers as logind does,
//! keeping every call it was made for the test to read. No machine's bus
//! and no machine's logind is anywhere near.

use std::fs::File;
use std::io::Read as _;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::sync::{Arc, Mutex, mpsc};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use atomos_compositor::input::Devices;
use atomos_compositor::logind::{self, DeviceNumber, Logind};
use atomos_compositor::session::{Screen, Seat, Session};
use atomos_dbus::connection::{BUS, BUS_PATH, Connection, PROPERTIES};
use atomos_dbus::message::{Kind, Message};
use atomos_dbus::signature::Type;
use atomos_dbus::value::{Array, Value};
use atomos_journal::Priority;
use atomos_syscall::event::{PollFd, PollFlags, poll};
use atomos_testkit::timeout::Timeout;

use super::devices::FakeDevices;

/// A bus of the test's own, gone when the test is: atomos-testkit's,
/// listening once it is started.
pub(crate) use atomos_testkit::bus::Bus;

/// The system bus logind is on, of the test's own: logind's name its
/// policy's alone, as on a machine.
pub(crate) fn system_bus() -> Bus {
    Bus::configured(
        "compositor-logind",
        atomos_testkit::bus::Configuration::system().owning(logind::LOGIND),
    )
}

/// [`system_bus`] with room for a flood of more than the compositor's
/// connection keeps while a call waits: four times
/// `atomos_dbus::connection::QUEUED_BYTES`, where the images' budget lets
/// one sender fill no more than half of 8 MiB, and passes over the rest --
/// for the tests of what the compositor does with a flood all the same.
pub(crate) fn flooded_system_bus() -> Bus {
    Bus::configured(
        "compositor-logind",
        atomos_testkit::bus::Configuration::system()
            .owning(logind::LOGIND)
            .outbox_budget(4 * atomos_dbus::connection::QUEUED_BYTES),
    )
}

/// How long a bus or logind is waited for.
const PATIENCE: Duration = Timeout::Start.duration();

/// The session the test's logind keeps.
pub(crate) const SESSION: &str = "/org/freedesktop/login1/session/_31";

/// Its seat.
pub(crate) const SEAT: &str = "/org/freedesktop/login1/seat/seat0";

/// logind's manager.
pub(crate) const MANAGER: &str = "/org/freedesktop/login1";

/// The manager's interface.
const MANAGER_INTERFACE: &str = "org.freedesktop.login1.Manager";

/// `/dev/null`'s numbers, the one device the test's logind gives.
pub(crate) const NULL: DeviceNumber = DeviceNumber { major: 1, minor: 3 };

/// How the test's logind keeps its session.
#[derive(Debug, Clone)]
pub(crate) struct Keeping {
    pub(crate) seat: (&'static str, &'static str),
    pub(crate) terminal: u32,
    pub(crate) refuses_control: bool,
    /// Whether the session is in front when the compositor starts.
    pub(crate) active: bool,
    /// The method before whose answer the compositor is flooded, and by
    /// whom: more messages than its connection keeps while a call waits,
    /// sent to it by name, then logind's own word -- `/dev/null` given
    /// back, and the session leaving the front -- then the answer.
    pub(crate) floods_before: Option<(&'static str, Flooder)>,
    /// The call answered with a body of no method's shape, and how: a
    /// method's name, or `Get` and the property's.
    pub(crate) misanswers: Option<(&'static str, Misanswer)>,
    /// The methods of the manager and the session refused as not
    /// permitted: `Inhibit`, `SetLockedHint`.
    pub(crate) refused: &'static [&'static str],
    /// Whether a sleep runs: an inhibitor of it is refused, as logind
    /// refuses one then.
    pub(crate) sleeping: bool,
    /// Told where the test's logind found its name held by another as it
    /// asked for it, and waits for the bus to say the name is let go: the
    /// test that starts a logind while the last one holds the name knows
    /// then that it was asked for first.
    pub(crate) name_held: Option<mpsc::Sender<()>>,
    /// Told each time an inhibitor it handed out is let go: its far end,
    /// which it keeps, reads end of file once every copy of the
    /// descriptor is closed -- the compositor's, and those the bus and the
    /// test's logind let go of on threads and in processes of their own.
    pub(crate) inhibitor_released: Option<mpsc::Sender<()>>,
}

/// Who floods the compositor ([`Keeping::floods_before`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Flooder {
    /// A stranger on the bus, from a connection of their own.
    Stranger,
    /// logind itself, which never does.
    Logind,
}

/// How the test's logind answers a call of no method's shape.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Misanswer {
    /// With nothing in the answer's body.
    Empty,
    /// With a property of no property's type: a structure of one byte.
    WrongType,
}

impl Default for Keeping {
    fn default() -> Self {
        Self {
            seat: ("seat0", SEAT),
            terminal: 2,
            refuses_control: false,
            active: true,
            floods_before: None,
            misanswers: None,
            refused: &[],
            sleeping: false,
            name_held: None,
            inhibitor_released: None,
        }
    }
}

/// What the test asks its logind to say.
#[derive(Clone, Copy)]
pub(crate) enum Say {
    /// `PauseDevice` of `/dev/null`, of this kind.
    Pause(&'static str),
    /// `PauseDevice` with arguments of the wrong types.
    PauseMalformed,
    /// `ResumeDevice` of `/dev/null`, opened again.
    Resume,
    /// `ResumeDevice` without a descriptor.
    ResumeMalformed,
    /// `PropertiesChanged`: `Active` with its value, or said changed
    /// without it (the session's value then this one).
    Active(bool, bool),
    /// `PropertiesChanged` of the seat's interface.
    OtherInterface,
    /// `PropertiesChanged` of the session, not of `Active`.
    OtherProperty,
    /// `PropertiesChanged` with arguments of the wrong types.
    PropertiesMalformed,
    /// A signal of the session's interface the compositor does not read,
    /// sent to it by name.
    Unread,
    /// `Lock` on the session.
    Lock,
    /// `Unlock` on the session.
    Unlock,
    /// `PrepareForSleep` on the manager: about to sleep, or woke.
    Sleep(bool),
    /// `PrepareForSleep` with an argument of the wrong type.
    SleepMalformed,
    /// A signal of the manager's the compositor does not read
    /// (`SessionNew`), sent to it by name, past its match rules.
    ManagerOther,
    /// `PrepareForSleep` on the session's object rather than the
    /// manager's, sent to it by name, past its match rules.
    SleepOnTheSession,
    /// A method call to the compositor, which it does not serve.
    Call,
    /// logind lets its name go: it stopped.
    Leave,
    /// `NameOwnerChanged` of logind's name, sent by the test's logind
    /// rather than the bus, to the compositor by name.
    ForgedOwner,
}

/// What the test's logind keeps for the test to read: every call made,
/// and the far end of every inhibitor it handed out.
#[derive(Default)]
struct Logged {
    calls: Mutex<Vec<String>>,
    inhibitors: Mutex<Vec<UnixStream>>,
}

/// The calls made of a test's logind ([`FakeLogind::record`]).
pub(crate) struct Calls(Arc<Logged>);

impl Calls {
    /// Every call made so far.
    pub(crate) fn read(&self) -> Vec<String> {
        self.0.calls.lock().expect("the calls' lock").clone()
    }
}

impl std::fmt::Debug for Calls {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_tuple("Calls").field(&self.read()).finish()
    }
}

/// The test's logind, on a thread of its own.
pub(crate) struct FakeLogind {
    logged: Arc<Logged>,
    say: Option<mpsc::Sender<Say>>,
    thread: Option<JoinHandle<()>>,
}

impl FakeLogind {
    pub(crate) fn start(bus: &Bus, keeping: Keeping) -> Self {
        let logged = Arc::new(Logged::default());
        let (say, heard) = mpsc::channel();
        let (ready, started) = mpsc::channel();
        let address = bus.address().to_owned();
        let kept = Arc::clone(&logged);
        let thread = std::thread::spawn(move || play(&address, &keeping, &kept, &heard, &ready));
        started.recv_timeout(PATIENCE).expect("logind on the bus");
        Self {
            logged,
            say: Some(say),
            thread: Some(thread),
        }
    }

    /// Every call made so far.
    pub(crate) fn calls(&self) -> Vec<String> {
        self.logged.calls.lock().expect("the calls' lock").clone()
    }

    /// Every call made of it, read where the test's logind is not at hand:
    /// a screen of the test's own reads what logind was asked by the time
    /// it is told something.
    pub(crate) fn record(&self) -> Calls {
        Calls(Arc::clone(&self.logged))
    }

    /// How many inhibitors were handed out, and how many of them the
    /// compositor still holds: one whose far end reads no end of file.
    pub(crate) fn inhibitors(&self) -> (usize, usize) {
        let inhibitors = self.logged.inhibitors.lock().expect("the inhibitors' lock");
        let held = inhibitors
            .iter()
            .filter(|far| {
                far.set_nonblocking(true).expect("non-blocking");
                let mut byte = [0_u8; 1];
                matches!(
                    (&**far).read(&mut byte),
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock
                )
            })
            .count();
        (inhibitors.len(), held)
    }

    pub(crate) fn say(&self, said: Say) {
        self.say
            .as_ref()
            .expect("logind playing")
            .send(said)
            .expect("logind listening");
    }
}

impl Drop for FakeLogind {
    fn drop(&mut self) {
        drop(self.say.take());
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// An answer of the error `name` to `call`.
fn error(call: &Message, name: &str, text: &str) -> Message {
    Message::error(call, name, text).expect("an error")
}

/// What the test's logind answers `call` with.
fn reply(call: &Message, body: Vec<Value>) -> Message {
    Message::method_return(call)
        .and_then(|answer| answer.with_body(body))
        .expect("an answer")
}

/// A call of the bus's own method `member` with `body`.
fn driver(member: &str, body: Vec<Value>) -> Message {
    Message::method_call(BUS_PATH, member)
        .and_then(|call| call.with_interface(BUS))
        .and_then(|call| call.with_destination(BUS))
        .and_then(|call| call.with_body(body))
        .expect("a call of the bus")
}

/// A signal on the test's session, of `interface`'s `member`, of `body`.
fn signal(interface: &str, member: &str, body: Vec<Value>) -> Message {
    signal_on(SESSION, interface, member, body)
}

/// A signal on the object `path`, of `interface`'s `member`, of `body`.
fn signal_on(path: &str, interface: &str, member: &str, body: Vec<Value>) -> Message {
    Message::signal(path, interface, member)
        .and_then(|signal| signal.with_body(body))
        .expect("a signal")
}

/// `PropertiesChanged` of `interface`: `name` changed to `value`, or said
/// changed without its value.
fn changed(interface: &str, name: &str, value: Option<bool>) -> Message {
    let (changed, invalidated) = match value {
        Some(value) => (
            vec![(name.into(), Value::Variant(Box::new(value.into())))],
            Vec::new(),
        ),
        None => (Vec::new(), vec![name.into()]),
    };
    signal(
        PROPERTIES,
        "PropertiesChanged",
        vec![
            interface.into(),
            Array::dictionary(Type::String, Type::Variant, changed)
                .expect("a dictionary")
                .into(),
            Array::new(Type::String, invalidated)
                .expect("the names")
                .into(),
        ],
    )
}

/// The flood [`Keeping::floods_before`] sends: signals of a mebibyte each
/// by name, more bytes than the compositor's connection keeps while a call
/// waits.
const FLOOD: usize = 20;

/// logind's name taken on `connection`, not queued for
/// (`DBUS_NAME_FLAG_DO_NOT_QUEUE`). The fake before it on the same bus may
/// still hold it: the bus lets it go only once it has seen that
/// connection close, and answers 3, the name exists, until then. Then
/// `held` is told, and the name is asked for once more as the bus says
/// that nobody holds it -- by its `NameOwnerChanged`, or at once where the
/// name was let go meanwhile -- and nobody else asks for it meanwhile: the
/// test's fakes play logind one after another.
fn own_name(connection: &mut Connection, held: Option<&mpsc::Sender<()>>) {
    let ask = |connection: &mut Connection| {
        connection
            .request_name(logind::LOGIND, 4, PATIENCE)
            .expect("logind's name")
    };
    if ask(connection) == 1 {
        return;
    }
    if let Some(held) = held {
        held.send(()).expect("the test listening");
    }
    assert!(
        connection
            .until_name_owner(logind::LOGIND, None, PATIENCE)
            .expect("logind's name followed"),
        "logind's name stayed taken"
    );
    assert_eq!(ask(connection), 1, "logind's name let go");
}

/// Plays logind on the bus at `address` until the test hangs up.
fn play(
    address: &str,
    keeping: &Keeping,
    logged: &Logged,
    heard: &mpsc::Receiver<Say>,
    ready: &mpsc::Sender<()>,
) {
    let mut connection = Connection::open(address, PATIENCE).expect("logind's connection");
    own_name(&mut connection, keeping.name_held.as_ref());
    let mut active = keeping.active;
    let mut compositor = None::<String>;
    ready.send(()).expect("the test waiting");
    loop {
        // The bus ended under it: the test that ends it reads what the
        // compositor makes of that.
        let Ok(received) = connection.receive(Duration::from_millis(5)) else {
            return;
        };
        if let Some(call) = received.filter(|message| message.kind() == Kind::MethodCall) {
            if let Some(sender) = call.sender() {
                compositor = Some(sender.to_string());
            }
            if let Some((_, flooder)) = keeping
                .floods_before
                .filter(|(method, _)| call.member().is_some_and(|member| &**member == *method))
            {
                let to = compositor.as_deref().expect("the compositor known");
                flooded_then_said(&mut connection, address, to, flooder);
                active = false;
            }
            let answer = answer(&call, keeping, active, logged);
            let _ = connection.send(&answer, PATIENCE);
        }
        // What the test asked to be said, after every call too: a
        // compositor that calls without pause is told all the same.
        let said = match heard.try_recv() {
            Ok(said) => said,
            Err(mpsc::TryRecvError::Empty) => continue,
            Err(mpsc::TryRecvError::Disconnected) => {
                // Let go before the thread ends, so that the next logind
                // of the test finds the name free, not still held by a
                // connection the bus has yet to see closed.
                let _ = connection.call(
                    &driver("ReleaseName", vec![logind::LOGIND.into()]),
                    PATIENCE,
                );
                return;
            }
        };
        let to = compositor.clone().expect("the compositor known");
        if let Say::Active(value, _) = said {
            active = value;
        }
        // Every word but logind's leaving is a message to send.
        let Some(message) = message_of(said, &to) else {
            connection
                .call(
                    &driver("ReleaseName", vec![logind::LOGIND.into()]),
                    PATIENCE,
                )
                .expect("logind's name let go");
            continue;
        };
        connection
            .send(&message, PATIENCE)
            .expect("the signal sent");
    }
}

/// What logind sends to say `said`, to the compositor at `to` where it is
/// sent by name: none where logind leaves the bus instead.
fn message_of(said: Say, to: &str) -> Option<Message> {
    let session = "org.freedesktop.login1.Session";
    let null = || vec![NULL.major.into(), NULL.minor.into()];
    let message = match said {
        Say::Pause(kind) => {
            let mut body = null();
            body.push(kind.into());
            signal(session, "PauseDevice", body)
        }
        Say::PauseMalformed => signal(session, "PauseDevice", vec!["pause".into()]),
        Say::Resume => {
            let mut body = null();
            body.push(Value::UnixFd(0));
            signal(session, "ResumeDevice", body).with_fds(vec![self::null()])
        }
        Say::ResumeMalformed => signal(session, "ResumeDevice", null()),
        Say::Active(value, with_value) => changed(session, "Active", with_value.then_some(value)),
        Say::OtherInterface => changed("org.freedesktop.login1.Seat", "Active", Some(false)),
        Say::OtherProperty => changed(session, "IdleHint", None),
        Say::PropertiesMalformed => signal(PROPERTIES, "PropertiesChanged", vec![7_u32.into()]),
        Say::Unread => signal(session, "Unread", Vec::new())
            .with_destination(to)
            .expect("addressed"),
        Say::Lock => signal(session, "Lock", Vec::new()),
        Say::Unlock => signal(session, "Unlock", Vec::new()),
        Say::Sleep(sleeping) => signal_on(
            MANAGER,
            MANAGER_INTERFACE,
            "PrepareForSleep",
            vec![sleeping.into()],
        ),
        Say::SleepMalformed => signal_on(
            MANAGER,
            MANAGER_INTERFACE,
            "PrepareForSleep",
            vec!["now".into()],
        ),
        Say::ManagerOther => signal_on(
            MANAGER,
            MANAGER_INTERFACE,
            "SessionNew",
            vec![
                "32".into(),
                Value::ObjectPath(atomos_dbus::names::ObjectPath::read(SESSION).expect("a path")),
            ],
        )
        .with_destination(to)
        .expect("addressed"),
        Say::SleepOnTheSession => signal(MANAGER_INTERFACE, "PrepareForSleep", vec![true.into()])
            .with_destination(to)
            .expect("addressed"),
        Say::Call => Message::method_call(SESSION, "Hello")
            .and_then(|call| call.with_interface("org.example"))
            .and_then(|call| call.with_destination(to))
            .map(|call| call.with_flags(atomos_dbus::message::Flags::NO_REPLY_EXPECTED))
            .expect("a call"),
        Say::Leave => return None,
        Say::ForgedOwner => Message::signal(BUS_PATH, BUS, "NameOwnerChanged")
            .and_then(|forged| forged.with_body(vec![logind::LOGIND.into(), "".into(), "".into()]))
            .and_then(|forged| forged.with_destination(to))
            .expect("a signal"),
    };
    Some(message)
}

/// The flood [`Keeping::floods_before`] asks for, sent to `to` by
/// `flooder`, then logind's own word on `logind`: `/dev/null` given back,
/// and the session leaving the front.
fn flooded_then_said(logind: &mut Connection, address: &str, to: &str, flooder: Flooder) {
    match flooder {
        Flooder::Stranger => {
            let mut stranger =
                Connection::open(address, PATIENCE).expect("a stranger's connection");
            flooded(&mut stranger, to);
            // Every one delivered before logind's own goes: the bus keeps
            // the order of each sender's messages, not across senders.
            stranger
                .call(&driver("GetId", Vec::new()), PATIENCE)
                .expect("the bus answered after the flood");
        }
        Flooder::Logind => flooded(logind, to),
    }
    let mut resumed = vec![NULL.major.into(), NULL.minor.into()];
    resumed.push(Value::UnixFd(0));
    for word in [
        signal("org.freedesktop.login1.Session", "ResumeDevice", resumed).with_fds(vec![null()]),
        changed("org.freedesktop.login1.Session", "Active", Some(false)),
    ] {
        let _ = logind.send(&word, PATIENCE);
    }
}

/// [`FLOOD`] signals of a mebibyte each, sent to `to` by name from
/// `flooder`.
fn flooded(flooder: &mut Connection, to: &str) {
    let junk = "x".repeat(1 << 20);
    for _ in 0..FLOOD {
        let message = Message::signal("/org/example", "org.example", "Junk")
            .and_then(|junk_signal| junk_signal.with_body(vec![junk.as_str().into()]))
            .and_then(|junk_signal| junk_signal.with_destination(to))
            .expect("a signal");
        flooder.send(&message, PATIENCE).expect("sent");
    }
}

/// The seat of the test's session on the logind of `bus`, with devices of
/// the test's own that bring nothing.
pub(crate) fn seat(bus: &Bus) -> Seat {
    seat_with(bus, FakeDevices::none())
}

/// The seat of the test's session on the logind of `bus`, its input read
/// by `devices`.
pub(crate) fn seat_with(bus: &Bus, devices: impl Devices + 'static) -> Seat {
    let logind = Logind::connect_to_session(Some(bus.address()), Some("31")).expect("logind");
    Seat::with_devices(logind, devices)
}

/// The seat of the test's session on the logind of `bus`, its devices read
/// through libinput: the machine's input devices are offered to it, and the
/// test's logind refuses every one, so libinput goes on without them.
pub(crate) fn libinput_seat(bus: &Bus) -> Seat {
    let logind = Logind::connect_to_session(Some(bus.address()), Some("31")).expect("logind");
    Seat::new(logind).expect("the seat's devices")
}

/// What `session` said once it read what logind said.
pub(crate) fn said_by_logind<S: Screen>(session: &mut Session<S>) -> Vec<(Priority, String)> {
    let started = Instant::now();
    loop {
        session
            .read_logind(session.now_us().expect("the clock"))
            .expect("logind read");
        let said = session.take_said();
        if !said.is_empty() {
            return said;
        }
        assert!(started.elapsed() < Timeout::Answer.duration(), "never said");
    }
}

/// A descriptor of `/dev/null`, as logind hands one over.
pub(crate) fn null() -> OwnedFd {
    OwnedFd::from(File::open("/dev/null").expect("/dev/null"))
}

/// Tells `released` once `far`, the far end of an inhibitor handed out,
/// reads end of file -- nothing is ever written to its other end, so
/// `poll(2)` says it readable only then -- within the patience of an
/// answer, on a thread of its own; a far end still held then is told of
/// by no one, and the test waiting for the word fails at its own bound.
fn watch_release(far: &UnixStream, released: mpsc::Sender<()>) {
    let watched = far.try_clone().expect("the inhibitor's far end");
    std::thread::spawn(move || {
        let until = Instant::now() + PATIENCE;
        let mut polled = [PollFd::new(&watched, PollFlags::IN)];
        let ready = atomos_testkit::polled::within(until, |left| poll(&mut polled, Some(left)))
            .unwrap_or_else(|error| {
                panic!("the inhibitor watched: {}", atomos_error::said(&error))
            });
        let mut byte = [0_u8; 1];
        if ready == 1 && matches!((&watched).read(&mut byte), Ok(0)) {
            let _told = released.send(());
        }
    });
}

/// logind's answer to `call`, which is kept.
fn answer(call: &Message, keeping: &Keeping, active: bool, logged: &Logged) -> Message {
    let member = call.member().map_or_default(ToString::to_string);
    let path = call.path().map_or_default(ToString::to_string);
    let arguments: Vec<String> = call
        .body()
        .expect("a call's body")
        .iter()
        .map(|argument| match argument {
            Value::String(text) => text.clone(),
            Value::Boolean(truth) => u8::from(*truth).to_string(),
            Value::Uint32(number) => number.to_string(),
            _ => String::new(),
        })
        .collect();
    logged.calls.lock().expect("the calls' lock").push(
        format!("{member} {}", arguments.join(" "))
            .trim_end()
            .to_owned(),
    );
    let asked = match arguments.get(1) {
        Some(property) if member == "Get" => format!("Get {property}"),
        _ => member.clone(),
    };
    if let Some((misanswered, how)) = keeping.misanswers
        && misanswered == asked
    {
        let body = match how {
            Misanswer::Empty => Vec::new(),
            Misanswer::WrongType => {
                vec![Value::Variant(Box::new(Value::Struct(vec![0_u8.into()])))]
            }
        };
        return reply(call, body);
    }
    let path_of =
        |text: &str| Value::ObjectPath(atomos_dbus::names::ObjectPath::read(text).expect("a path"));
    match (path.as_str(), member.as_str()) {
        (MANAGER, "GetSession") if arguments == ["31"] => reply(call, vec![path_of(SESSION)]),
        (MANAGER, "GetSession") => error(
            call,
            "org.freedesktop.login1.NoSuchSession",
            "No session '99' known",
        ),
        (MANAGER, "GetSessionByPID") => reply(call, vec![path_of(SESSION)]),
        (SESSION, "Get") => {
            let value = match arguments[1].as_str() {
                "Seat" => Value::Struct(vec![keeping.seat.0.into(), path_of(keeping.seat.1)]),
                "VTNr" => keeping.terminal.into(),
                _ => active.into(),
            };
            reply(call, vec![Value::Variant(Box::new(value))])
        }
        (SESSION, "TakeControl") if keeping.refuses_control => error(
            call,
            "org.freedesktop.DBus.Error.AccessDenied",
            "Cannot take control, another controller is active",
        ),
        (SESSION, "TakeDevice") if arguments != ["1", "3"] => error(
            call,
            "org.freedesktop.DBus.Error.AccessDenied",
            "Device not on the session's seat",
        ),
        (SESSION, "TakeDevice") => {
            reply(call, vec![Value::UnixFd(0), (!active).into()]).with_fds(vec![null()])
        }
        (MANAGER | SESSION, member) if keeping.refused.contains(&member) => error(
            call,
            "org.freedesktop.DBus.Error.AccessDenied",
            "Permission denied",
        ),
        (MANAGER, "Inhibit") if keeping.sleeping => error(
            call,
            "org.freedesktop.login1.OperationInProgress",
            "The operation inhibition has been requested for is already running",
        ),
        (MANAGER, "Inhibit") => {
            let (near, far) = UnixStream::pair().expect("a socket pair");
            if let Some(released) = keeping.inhibitor_released.clone() {
                watch_release(&far, released);
            }
            logged
                .inhibitors
                .lock()
                .expect("the inhibitors' lock")
                .push(far);
            reply(call, vec![Value::UnixFd(0)]).with_fds(vec![OwnedFd::from(near)])
        }
        (SEAT, "SwitchTo") if arguments != ["3"] => error(
            call,
            "org.freedesktop.DBus.Error.InvalidArgs",
            "Invalid virtual terminal",
        ),
        _ => reply(call, Vec::new()),
    }
}
