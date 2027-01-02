// SPDX-License-Identifier: Apache-2.0

//! logind played on a test's system bus, as systemd 257 answers: a thread
//! that owns its name, answers the seat's and the session's properties as
//! the test sets them -- one of them garbled where the test asks --, sends
//! the signals the test hands it, and lets its name go when the test stops
//! it.

use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

use atomos_dbus::connection;
use atomos_dbus::message::{Kind, Message};
use atomos_dbus::names::ObjectPath;
use atomos_dbus::signature::Type;
use atomos_dbus::specified::{ACCESS_DENIED, PROPERTIES, UNKNOWN_PROPERTY};
use atomos_dbus::value::{Array, Value};
use atomos_hotplug::presence::logind::LOGIND;
use atomos_namespace::{ReverseDomainName, Standard};
use atomos_testkit::bus::Bus;
use atomos_testkit::timeout::Timeout;

/// How long the played logind waits for a call before it looks for a
/// signal the test handed it: a moment, so that a signal is sent soon.
const PATIENCE: std::time::Duration = std::time::Duration::from_millis(20);

/// The person's session.
pub(crate) const SESSION: &str = "/org/freedesktop/login1/session/c1";

/// The seat's facts as the played logind says them.
#[derive(Clone, Default)]
pub(crate) struct Seat {
    /// The seat's active session's path, `/` for none.
    pub(crate) active: Arc<Mutex<&'static str>>,
    /// The session's `LockedHint`.
    pub(crate) locked: Arc<AtomicBool>,
    /// Whether the session's person logged out: `ListSessions` lists no
    /// session.
    pub(crate) logged_out: Arc<AtomicBool>,
    /// The manager's `PreparingForSleep`.
    pub(crate) sleeping: Arc<AtomicBool>,
    /// logind's end of each `delay` inhibitor handed out -- kept once the
    /// answer that hands it out is sent, so that a test that sees one finds
    /// nothing of logind's in flight: it reads its end of the file once the
    /// holder let go.
    pub(crate) inhibitors: Arc<Mutex<Vec<UnixStream>>>,
    /// The property answered in a shape logind never gives; `Inhibit`
    /// refused, or `Inhibit's answer` given in a shape logind never gives.
    pub(crate) garbled: Arc<Mutex<Option<&'static str>>>,
    /// Whether the machine goes to sleep -- `PrepareForSleep` sent -- just
    /// before the next `Inhibit` is answered, as the call waits.
    pub(crate) sleep_at_inhibit: Arc<AtomicBool>,
    /// The session the seat switches to once its active session was asked
    /// the next time: [`OTHER_SESSION`], another person's, as a switch at
    /// the seat lands between two of a caller's reads.
    pub(crate) switch_to: Arc<Mutex<Option<&'static str>>>,
}

impl Seat {
    /// A seat whose person's session is active and unlocked.
    pub(crate) fn unlocked() -> Self {
        let seat = Self::default();
        *seat.active.lock().expect("the seat") = SESSION;
        seat
    }
}

/// logind played on a bus.
pub(crate) struct Logind {
    signals: mpsc::Sender<Message>,
    stopped: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Logind {
    /// logind on `bus`, answering from `seat`; serving once this returns.
    pub(crate) fn start(bus: &Bus, seat: Seat) -> Self {
        let mut connection = bus.connect();
        assert_eq!(
            connection
                .request_name(
                    const { ReverseDomainName::standard(Standard::FreeDesktop, LOGIND) },
                    4,
                    Timeout::Answer.duration()
                )
                .expect("its name"),
            1
        );
        let (signals, outgoing) = mpsc::channel::<Message>();
        let stopped = Arc::new(AtomicBool::new(false));
        let stopping = Arc::clone(&stopped);
        let thread = std::thread::spawn(move || {
            while !stopping.load(Ordering::SeqCst) {
                while let Ok(signal) = outgoing.try_recv() {
                    connection
                        .send(&signal, Timeout::Answer.duration())
                        .expect("a signal sent");
                }
                let call = match connection.receive(PATIENCE) {
                    Ok(Some(call)) => call,
                    Ok(None) => continue,
                    Err(error) => {
                        // The bus is gone, stopped by the test: logind has
                        // nobody left to answer or to tell.
                        assert!(
                            matches!(error, connection::Error::Closed),
                            "the bus: {}",
                            atomos_error::said(&error)
                        );
                        return;
                    }
                };
                if call.kind() == Kind::MethodCall {
                    let inhibit = call
                        .member()
                        .is_some_and(|member| member.as_ref() == "Inhibit");
                    if inhibit && seat.sleep_at_inhibit.swap(false, Ordering::SeqCst) {
                        seat.sleeping.store(true, Ordering::SeqCst);
                        connection
                            .send(&sleep(true), Timeout::Answer.duration())
                            .expect("a signal sent");
                    }
                    let listing = call
                        .member()
                        .is_some_and(|member| member.as_ref() == "ListSessions");
                    let (answer, kept) = if inhibit {
                        inhibited(&call, &seat)
                    } else if listing {
                        (listed(&call, &seat), None)
                    } else {
                        (answered(&call, &seat), None)
                    };
                    connection
                        .send(&answer, Timeout::Answer.duration())
                        .expect("an answer sent");
                    if let Some(kept) = kept {
                        seat.inhibitors.lock().expect("the seat").push(kept);
                    }
                }
            }
        });
        Self {
            signals,
            stopped,
            thread: Some(thread),
        }
    }

    /// `signal` sent as logind.
    pub(crate) fn send(&self, signal: Message) {
        self.signals.send(signal).expect("handed");
    }

    /// Stopped: its connection closed, its name let go.
    pub(crate) fn stop(mut self) {
        self.stopped.store(true, Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            thread.join().expect("its thread");
        }
    }
}

/// The answer to `call`, an `Inhibit`: a descriptor, and its other end for
/// `seat` to keep once the answer is sent -- or logind's refusal where the
/// test garbles it, and nothing to keep.
fn inhibited(call: &Message, seat: &Seat) -> (Message, Option<UnixStream>) {
    let garbled = *seat.garbled.lock().expect("the seat");
    if garbled == Some("Inhibit") {
        let refusal = Message::error(call, ACCESS_DENIED, "no");
        return (refusal.expect("an error"), None);
    }
    if garbled == Some("Inhibit's answer") {
        let answer = Message::method_return(call);
        return (answer.expect("an answer without a descriptor"), None);
    }
    let (held, kept) = UnixStream::pair().expect("a pair");
    let answer = Message::method_return(call)
        .and_then(|answer| answer.with_body(vec![Value::UnixFd(0)]))
        .map(|answer| answer.with_fds(vec![OwnedFd::from(held)]))
        .expect("an answer");
    (answer, Some(kept))
}

impl Seat {
    /// How many inhibitors logind handed out.
    pub(crate) fn inhibited(&self) -> usize {
        self.inhibitors.lock().expect("the seat").len()
    }

    /// Whether the inhibitor handed out last was let go by its holder.
    pub(crate) fn let_go(&self) -> bool {
        self.inhibitors
            .lock()
            .expect("the seat")
            .last()
            .is_some_and(|kept| {
                kept.set_nonblocking(true).expect("not blocking");
                matches!(std::io::Read::read(&mut &*kept, &mut [0_u8; 1]), Ok(0))
            })
    }
}

/// The answer to `call`, a `Get` of a property of `seat`'s.
fn answered(call: &Message, seat: &Seat) -> Message {
    let body = call.body().unwrap_or_default().to_vec();
    let property = body
        .get(1)
        .and_then(Value::string)
        .unwrap_or_default()
        .to_owned();
    if *seat.garbled.lock().expect("the seat") == Some(property.as_str()) {
        return returned(call, 7_u32.into());
    }
    // What is asked of the other person's session, or of their user, is
    // theirs.
    let of_the_other = call
        .path()
        .is_some_and(|path| *path == *OTHER_SESSION || *path == *OTHER_USER);
    let value: Value = match property.as_str() {
        "ActiveSession" => {
            let mut active = seat.active.lock().expect("the seat");
            let answer = Value::Struct(vec![
                "c1".into(),
                Value::ObjectPath(ObjectPath::read(*active).expect("a path")),
            ]);
            if let Some(next) = seat.switch_to.lock().expect("the seat").take() {
                *active = next;
            }
            answer
        }
        "User" if of_the_other => Value::Struct(vec![
            OTHER_UID.into(),
            Value::ObjectPath(ObjectPath::read(OTHER_USER).expect("a path")),
        ]),
        "Name" if of_the_other => OTHER_PERSON.into(),
        "GID" if of_the_other => OTHER_UID.into(),
        "Class" => "user".into(),
        "Type" => "wayland".into(),
        "State" => "active".into(),
        "Remote" => false.into(),
        "LockedHint" => seat.locked.load(Ordering::SeqCst).into(),
        "PreparingForSleep" => seat.sleeping.load(Ordering::SeqCst).into(),
        "User" => Value::Struct(vec![
            person_uid().into(),
            Value::ObjectPath(ObjectPath::read(USER).expect("a path")),
        ]),
        "Name" => PERSON.into(),
        "GID" => atomos_syscall::process::getgid().as_raw().into(),
        _ => {
            return Message::error(call, UNKNOWN_PROPERTY, "no").expect("an error");
        }
    };
    returned(call, value)
}

/// The person of the session: the test's own account, so that the test's
/// own connection asks as the person present.
pub(crate) const PERSON: &str = "anna";

/// The person's user object.
const USER: &str = "/org/freedesktop/login1/user/_1000";

/// Another person's session on the seat, locked or the greeter's: never
/// the present person's.
pub(crate) const OTHER_SESSION: &str = "/org/freedesktop/login1/session/c2";

/// The other person, by name.
pub(crate) const OTHER_PERSON: &str = "bert";

/// The other person's account's number, and their group's.
pub(crate) const OTHER_UID: u32 = 4242;

/// The other person's user object.
const OTHER_USER: &str = "/org/freedesktop/login1/user/_4242";

/// The person's account's number: the test's own.
pub(crate) fn person_uid() -> u32 {
    atomos_syscall::process::getuid().as_raw()
}

/// The answer to `call`, a `ListSessions`: the person's session on the
/// seat, as `a(susso)`, or none once they logged out.
fn listed(call: &Message, seat: &Seat) -> Message {
    let sessions = if seat.logged_out.load(Ordering::SeqCst) {
        Vec::new()
    } else {
        vec![Value::Struct(vec![
            "c1".into(),
            person_uid().into(),
            PERSON.into(),
            "seat0".into(),
            Value::ObjectPath(ObjectPath::read(SESSION).expect("a path")),
        ])]
    };
    let element = Type::Struct(vec![
        Type::String,
        Type::Uint32,
        Type::String,
        Type::String,
        Type::ObjectPath,
    ]);
    Message::method_return(call)
        .and_then(|answer| {
            answer.with_body(vec![Value::Array(
                Array::new(element, sessions).expect("sessions"),
            )])
        })
        .expect("an answer")
}

/// The answer to `call` with `value` in its variant.
fn returned(call: &Message, value: Value) -> Message {
    Message::method_return(call)
        .and_then(|answer| answer.with_body(vec![Value::Variant(Box::new(value))]))
        .expect("an answer")
}

/// `name`, one of freedesktop.org's: logind's, the bus's.
const fn freedesktop(name: &'static str) -> ReverseDomainName {
    ReverseDomainName::standard(Standard::FreeDesktop, name)
}

/// A signal of logind's.
pub(crate) fn signal(path: &str, interface: ReverseDomainName, member: &str) -> Message {
    Message::signal(path, interface, member).expect("a signal")
}

/// logind's `Lock` of the session.
pub(crate) fn lock() -> Message {
    signal(
        SESSION,
        freedesktop("org.freedesktop.login1.Session"),
        "Lock",
    )
}

/// The manager's `PrepareForSleep`.
pub(crate) fn sleep(sleeping: bool) -> Message {
    signal(
        "/org/freedesktop/login1",
        freedesktop("org.freedesktop.login1.Manager"),
        "PrepareForSleep",
    )
    .with_body(vec![sleeping.into()])
    .expect("its body")
}

/// A `PropertiesChanged` of the session's `LockedHint`.
pub(crate) fn hint(locked: bool) -> Message {
    let changed = Array::variant_dictionary([("LockedHint".to_owned(), Value::from(locked))]);
    signal(SESSION, PROPERTIES, "PropertiesChanged")
        .with_body(vec![
            "org.freedesktop.login1.Session".into(),
            changed.into(),
            Array::new(Type::String, Vec::new())
                .expect("an array")
                .into(),
        ])
        .expect("its body")
}
