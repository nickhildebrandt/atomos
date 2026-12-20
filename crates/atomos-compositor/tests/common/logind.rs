// SPDX-License-Identifier: GPL-3.0-or-later

//! A logind of the test's own on a bus of the test's own: `dbus-daemon`,
//! started on a socket in a directory of its own, and a connection on a
//! thread of the test that holds logind's name and answers as logind does,
//! keeping every call it was made for the test to read. No machine's bus
//! and no machine's logind is anywhere near.

use std::cell::Cell;
use std::fs::File;
use std::os::fd::OwnedFd;
use std::process::{Child, Command, Stdio};
use std::rc::Rc;
use std::sync::{Arc, Mutex, mpsc};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use atomos_compositor::input::Devices;
use atomos_compositor::logind::{self, DeviceNumber, Logind};
use atomos_compositor::session::{Screen, Seat, Session};
use atomos_compositor::time::now_us;
use atomos_journal::Priority;
use atomos_testkit::timeout::Timeout;
use dbus::Message;
use dbus::arg::{PropMap, RefArg, Variant};
use dbus::blocking::LocalConnection;
use dbus::channel::{MatchingReceiver as _, Sender as _};
use dbus::message::MatchRule;

use super::devices::FakeDevices;

/// How long a bus or logind is waited for.
const PATIENCE: Duration = Timeout::Start.duration();

/// The session the test's logind keeps.
pub(crate) const SESSION: &str = "/org/freedesktop/login1/session/_31";

/// Its seat.
pub(crate) const SEAT: &str = "/org/freedesktop/login1/seat/seat0";

/// `/dev/null`'s numbers, the one device the test's logind gives.
pub(crate) const NULL: DeviceNumber = DeviceNumber { major: 1, minor: 3 };

/// A bus of the test's own, gone when the test is.
pub(crate) struct Bus {
    daemon: Child,
    _directory: tempfile::TempDir,
    pub(crate) address: String,
}

impl Bus {
    pub(crate) fn start() -> Self {
        // Under the system's temporary directory: dbus-daemon binds the
        // socket by its path, which deep in a checkout is longer than a
        // socket's address holds (108 bytes).
        let directory = tempfile::Builder::new()
            .prefix("atomos-compositor-logind-")
            .tempdir()
            .expect("a directory of the test's own");
        let socket = directory.path().join("bus");
        let daemon = Command::new("dbus-daemon")
            .arg("--session")
            .arg("--nofork")
            .arg("--nopidfile")
            .arg(format!("--address=unix:path={}", socket.display()))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap_or_else(|error| panic!("dbus-daemon: {}", atomos_journal::said(&error)));
        let started = Instant::now();
        while !socket.exists() {
            assert!(started.elapsed() < PATIENCE, "the bus did not come up");
            std::thread::sleep(Duration::from_millis(10));
        }
        Self {
            daemon,
            _directory: directory,
            address: format!("unix:path={}", socket.display()),
        }
    }
}

impl Bus {
    /// Ends the bus, under every connection to it.
    pub(crate) fn stop(&mut self) {
        let _ = self.daemon.kill();
        let _ = self.daemon.wait();
    }
}

impl Drop for Bus {
    fn drop(&mut self) {
        self.stop();
    }
}

/// How the test's logind keeps its session.
#[derive(Debug, Clone)]
pub(crate) struct Keeping {
    pub(crate) seat: (&'static str, &'static str),
    pub(crate) terminal: u32,
    pub(crate) refuses_control: bool,
    /// Whether the session is in front when the compositor starts.
    pub(crate) active: bool,
}

impl Default for Keeping {
    fn default() -> Self {
        Self {
            seat: ("seat0", SEAT),
            terminal: 2,
            refuses_control: false,
            active: true,
        }
    }
}

/// What the test asks its logind to say.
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
    Lock,
    /// A method call to the compositor, which it does not serve.
    Call,
    /// logind lets its name go: it stopped.
    Leave,
    /// `NameOwnerChanged` of logind's name, sent by the test's logind
    /// rather than the bus, to the compositor by name.
    ForgedOwner,
}

/// The test's logind, on a thread of its own.
pub(crate) struct FakeLogind {
    calls: Arc<Mutex<Vec<String>>>,
    say: Option<mpsc::Sender<Say>>,
    thread: Option<JoinHandle<()>>,
}

impl FakeLogind {
    pub(crate) fn start(bus: &Bus, keeping: Keeping) -> Self {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let (say, heard) = mpsc::channel();
        let (ready, started) = mpsc::channel();
        let address = bus.address.clone();
        let kept = Arc::clone(&calls);
        let thread = std::thread::spawn(move || play(&address, &keeping, &kept, &heard, &ready));
        started.recv_timeout(PATIENCE).expect("logind on the bus");
        Self {
            calls,
            say: Some(say),
            thread: Some(thread),
        }
    }

    /// Every call made so far.
    pub(crate) fn calls(&self) -> Vec<String> {
        self.calls.lock().expect("the calls' lock").clone()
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
    call.error(&name.into(), &std::ffi::CString::new(text).expect("a text"))
}

/// The seat of the test's session on the logind of `bus`, with devices of
/// the test's own that bring nothing.
pub(crate) fn seat(bus: &Bus) -> Seat {
    seat_with(bus, FakeDevices::none())
}

/// The seat of the test's session on the logind of `bus`, its input read
/// by `devices`.
pub(crate) fn seat_with(bus: &Bus, devices: impl Devices + 'static) -> Seat {
    let logind = Logind::connect_to_session(Some(&bus.address), Some("31")).expect("logind");
    Seat::with_devices(logind, devices)
}

/// The seat of the test's session on the logind of `bus`, its devices read
/// through libinput: the machine's input devices are offered to it, and the
/// test's logind refuses every one, so libinput goes on without them.
pub(crate) fn libinput_seat(bus: &Bus) -> Seat {
    let logind = Logind::connect_to_session(Some(&bus.address), Some("31")).expect("logind");
    Seat::new(logind).expect("the seat's devices")
}

/// What `session` said once it read what logind said.
pub(crate) fn said_by_logind<S: Screen>(session: &mut Session<S>) -> Vec<(Priority, String)> {
    let started = Instant::now();
    loop {
        session
            .read_logind(now_us().expect("the clock"))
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

/// Plays logind on the bus at `address` until the test hangs up.
fn play(
    address: &str,
    keeping: &Keeping,
    calls: &Arc<Mutex<Vec<String>>>,
    heard: &mpsc::Receiver<Say>,
    ready: &mpsc::Sender<()>,
) {
    let connection = LocalConnection::new_address(address).expect("logind's connection");
    connection
        .request_name(logind::LOGIND, false, true, true)
        .expect("logind's name");
    let active = Rc::new(Cell::new(keeping.active));
    let compositor = Rc::new(std::cell::RefCell::new(None::<String>));
    connection.start_receive(MatchRule::new_method_call(), {
        let (keeping, calls) = (keeping.clone(), Arc::clone(calls));
        let (active, compositor) = (Rc::clone(&active), Rc::clone(&compositor));
        Box::new(move |call: Message, connection| {
            if let Some(sender) = call.sender() {
                *compositor.borrow_mut() = Some(sender.to_string());
            }
            let answer = answer(&call, &keeping, active.get(), &calls);
            let _ = connection.send(answer);
            true
        })
    });
    ready.send(()).expect("the test waiting");
    loop {
        // The bus ended under it: the test that ends it reads what the
        // compositor makes of that.
        if connection.process(Duration::from_millis(5)).is_err() {
            return;
        }
        let said = match heard.try_recv() {
            Ok(said) => said,
            Err(mpsc::TryRecvError::Empty) => continue,
            Err(mpsc::TryRecvError::Disconnected) => return,
        };
        let to = compositor.borrow().clone().expect("the compositor known");
        let session = |interface: &str, member: &str| {
            Message::new_signal(SESSION, interface, member).expect("a signal")
        };
        let properties = "org.freedesktop.DBus.Properties";
        let changed = |interface: &str, name: &str, value: Option<bool>| {
            let mut changed = PropMap::new();
            let mut invalidated = Vec::<String>::new();
            match value {
                Some(value) => {
                    changed.insert(name.to_owned(), Variant(Box::new(value) as Box<dyn RefArg>));
                }
                None => invalidated.push(name.to_owned()),
            }
            session(properties, "PropertiesChanged").append3(interface, changed, invalidated)
        };
        let message = match said {
            Say::Pause(kind) => session("org.freedesktop.login1.Session", "PauseDevice")
                .append3(NULL.major, NULL.minor, kind),
            Say::PauseMalformed => {
                session("org.freedesktop.login1.Session", "PauseDevice").append1("pause")
            }
            Say::Resume => session("org.freedesktop.login1.Session", "ResumeDevice").append3(
                NULL.major,
                NULL.minor,
                null(),
            ),
            Say::ResumeMalformed => session("org.freedesktop.login1.Session", "ResumeDevice")
                .append2(NULL.major, NULL.minor),
            Say::Active(value, said) => {
                active.set(value);
                changed(
                    "org.freedesktop.login1.Session",
                    "Active",
                    said.then_some(value),
                )
            }
            Say::OtherInterface => changed("org.freedesktop.login1.Seat", "Active", Some(false)),
            Say::OtherProperty => changed("org.freedesktop.login1.Session", "IdleHint", None),
            Say::PropertiesMalformed => session(properties, "PropertiesChanged").append1(7_u32),
            Say::Lock => {
                let mut lock = session("org.freedesktop.login1.Session", "Lock");
                lock.set_destination(Some(to.into()));
                lock
            }
            Say::Call => {
                let mut call =
                    Message::new_method_call(&to, SESSION, "org.example", "Hello").expect("a call");
                call.set_no_reply(true);
                call
            }
            Say::Leave => {
                connection
                    .release_name(logind::LOGIND)
                    .expect("logind's name let go");
                continue;
            }
            Say::ForgedOwner => {
                let mut forged = Message::new_signal(
                    "/org/freedesktop/DBus",
                    "org.freedesktop.DBus",
                    "NameOwnerChanged",
                )
                .expect("a signal")
                .append3(logind::LOGIND, "", "");
                forged.set_destination(Some(to.into()));
                forged
            }
        };
        connection.send(message).expect("the signal sent");
    }
}

/// logind's answer to `call`, which is kept.
fn answer(call: &Message, keeping: &Keeping, active: bool, calls: &Mutex<Vec<String>>) -> Message {
    let member = call.member().map_or_default(|member| member.to_string());
    let path = call.path().map_or_default(|path| path.to_string());
    let arguments: Vec<String> = call
        .iter_init()
        .map(|argument| {
            argument
                .as_str()
                .map(str::to_owned)
                .or_else(|| argument.as_u64().map(|number| number.to_string()))
                .unwrap_or_default()
        })
        .collect();
    calls.lock().expect("the calls' lock").push(
        format!("{member} {}", arguments.join(" "))
            .trim_end()
            .to_owned(),
    );
    match (path.as_str(), member.as_str()) {
        ("/org/freedesktop/login1", "GetSession") if arguments == ["31"] => {
            call.method_return().append1(dbus::Path::from(SESSION))
        }
        ("/org/freedesktop/login1", "GetSession") => error(
            call,
            "org.freedesktop.login1.NoSuchSession",
            "No session '99' known",
        ),
        ("/org/freedesktop/login1", "GetSessionByPID") => {
            call.method_return().append1(dbus::Path::from(SESSION))
        }
        (SESSION, "Get") => match arguments[1].as_str() {
            "Seat" => call.method_return().append1(Variant((
                keeping.seat.0.to_owned(),
                dbus::Path::from(keeping.seat.1),
            ))),
            "VTNr" => call.method_return().append1(Variant(keeping.terminal)),
            _ => call.method_return().append1(Variant(active)),
        },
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
        (SESSION, "TakeDevice") => call.method_return().append2(null(), !active),
        (SEAT, "SwitchTo") if arguments != ["3"] => error(
            call,
            "org.freedesktop.DBus.Error.InvalidArgs",
            "Invalid virtual terminal",
        ),
        _ => call.method_return(),
    }
}
