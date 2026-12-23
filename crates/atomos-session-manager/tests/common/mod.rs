// SPDX-License-Identifier: Apache-2.0

//! A session laid out for the session manager: its two buses, atomos's own
//! broker hosted by atomos-testkit (CONTRIBUTING.md §7) -- the system bus,
//! where the test plays logind and its name alone may be owned, and the
//! person's session bus, where apps call the service and the test may play
//! the shell's end-session dialog -- and the service itself on a thread,
//! served until its buses go.
//!
//! The played logind answers `Inhibit` as systemd 257 does, with a
//! descriptor: one end of a pair of sockets whose other end the test keeps,
//! so that a test reads logind's own oracle -- an inhibitor holds exactly
//! as long as its descriptor is open somewhere -- by whether the kept end
//! hears its peer hang up.

#![expect(
    dead_code,
    reason = "every test binary compiles all of this and none uses all of it"
)]

use std::convert::Infallible;
use std::os::fd::OwnedFd;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use atomos_dbus::connection::{self, Connection};
use atomos_dbus::message::{Kind, Message};
use atomos_dbus::names::ObjectPath;
use atomos_dbus::value::Value;
use atomos_journal::notify::Supervisor;
use atomos_session_manager::ending::{ASKED_AT_MOST, DIALOG, DIALOG_PATH, SHELL};
use atomos_session_manager::interface::{INTERFACE, NAME, PATH};
use atomos_session_manager::program::{Error, Places, Service};
use atomos_syscall::event::{PollFd, PollFlags};
use atomos_syscall::time::Timespec;
use atomos_testkit::bus::{Bus, Configuration};
use atomos_testkit::timeout::Timeout;

/// The person the session is.
pub(crate) const UID: u32 = 1000;

/// The person's user, as logind names it.
pub(crate) const USER: &str = "/org/freedesktop/login1/user/_1000";

/// The person's graphical session, as logind names it.
pub(crate) const SESSION: &str = "/org/freedesktop/login1/session/c1";

/// GTK's `LOGOUT`.
pub(crate) const LOGOUT: u32 = 1;
/// GTK's `SWITCH`.
pub(crate) const SWITCH: u32 = 2;
/// GTK's `SUSPEND`.
pub(crate) const SUSPEND: u32 = 4;
/// GTK's `IDLE`.
pub(crate) const IDLE: u32 = 8;

/// How long a test waits between two looks at what it waits for.
pub(crate) fn pause() {
    std::thread::sleep(Duration::from_millis(5));
}

/// Waits until `done` holds, within [`Timeout::Answer`]; says `what` where
/// it never does.
pub(crate) fn awaited(what: &str, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + Timeout::Answer.duration();
    while !done() {
        assert!(Instant::now() < deadline, "waited in vain for {what}");
        pause();
    }
}

/// What the service says, kept for the test to read.
#[derive(Clone, Default)]
pub(crate) struct Journal(pub Arc<Mutex<Vec<u8>>>);

impl Journal {
    /// Everything said so far.
    pub(crate) fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().expect("the journal")).into_owned()
    }

    /// Waits until `words` have been said.
    pub(crate) fn awaited(&self, words: &str) {
        awaited(words, || self.text().contains(words));
    }
}

impl std::io::Write for Journal {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().expect("the journal").extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// What a played service answers a call.
pub(crate) enum Reply {
    /// Its answer, with this body.
    Values(Vec<Value>),
    /// Its answer, `h` 0, carrying this descriptor.
    Descriptor(OwnedFd),
    /// Its refusal, as this error.
    Refused(&'static str),
}

/// How a played service answers.
pub(crate) type Answerer = Box<dyn FnMut(&Message) -> Reply + Send>;

/// A service played on a bus, on a thread of its own: it owns its names,
/// answers each call as the test says, keeps every call it was made, and
/// sends the signals the test hands it.
pub(crate) struct Peer {
    calls: Arc<Mutex<Vec<Message>>>,
    outgoing: mpsc::Sender<Message>,
    stopped: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
    /// Its unique name.
    unique: String,
}

impl Peer {
    /// The service owning `names` on `bus`, answering by `answer`; serving
    /// once this returns.
    pub(crate) fn start(bus: &Bus, names: &[&str], mut answer: Answerer) -> Self {
        let mut connection = bus.connect();
        for name in names {
            let owned = connection
                .request_name(name, 4, Timeout::Answer.duration())
                .unwrap_or_else(|error| panic!("{name}: {}", atomos_error::said(&error)));
            assert_eq!(owned, 1, "{name} owned");
        }
        let unique = connection.unique_name().to_string();
        let calls = Arc::new(Mutex::new(Vec::new()));
        let stopped = Arc::new(AtomicBool::new(false));
        let (outgoing, signals) = mpsc::channel::<Message>();
        let thread = {
            let calls = Arc::clone(&calls);
            let stopped = Arc::clone(&stopped);
            std::thread::spawn(move || {
                while !stopped.load(Ordering::Relaxed) {
                    while let Ok(signal) = signals.try_recv() {
                        if connection
                            .send(&signal, Timeout::Answer.duration())
                            .is_err()
                        {
                            return;
                        }
                    }
                    let Ok(received) = connection.receive(Duration::from_millis(5)) else {
                        return;
                    };
                    let Some(call) = received.filter(|call| call.kind() == Kind::MethodCall) else {
                        continue;
                    };
                    let reply = match answer(&call) {
                        Reply::Values(body) => {
                            Message::method_return(&call).and_then(|answer| answer.with_body(body))
                        }
                        Reply::Descriptor(descriptor) => Message::method_return(&call)
                            .and_then(|answer| answer.with_body(vec![Value::UnixFd(0)]))
                            .map(|answer| answer.with_fds(vec![descriptor])),
                        Reply::Refused(name) => Message::error(&call, name, "refused by the test"),
                    }
                    .expect("an answer");
                    calls.lock().expect("the calls").push(call);
                    if connection.send(&reply, Timeout::Answer.duration()).is_err() {
                        return;
                    }
                }
            })
        };
        Self {
            calls,
            outgoing,
            stopped,
            thread: Some(thread),
            unique,
        }
    }

    /// The bodies of the calls of `member` made so far, in order.
    pub(crate) fn calls(&self, member: &str) -> Vec<Vec<Value>> {
        self.calls
            .lock()
            .expect("the calls")
            .iter()
            .filter(|call| call.member().map(ToString::to_string).as_deref() == Some(member))
            .map(|call| call.body().map_or_default(<[Value]>::to_vec))
            .collect()
    }

    /// The paths of the calls of `member` made so far, in order.
    pub(crate) fn paths(&self, member: &str) -> Vec<String> {
        self.calls
            .lock()
            .expect("the calls")
            .iter()
            .filter(|call| call.member().map(ToString::to_string).as_deref() == Some(member))
            .filter_map(|call| call.path().map(ToString::to_string))
            .collect()
    }

    /// Its unique name on its bus.
    pub(crate) fn unique(&self) -> &str {
        &self.unique
    }

    /// Sends `signal`.
    pub(crate) fn emit(&self, signal: Message) {
        self.outgoing.send(signal).expect("the service runs");
    }

    /// The service gone from the bus once this returns: its connection
    /// closed, its names let go of -- as a service that exits.
    pub(crate) fn stop(&mut self) {
        self.stopped.store(true, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

impl Drop for Peer {
    fn drop(&mut self) {
        self.stop();
    }
}

/// How the played logind answers.
#[derive(Clone)]
pub(crate) struct Said {
    /// The user's `Display`: the session's path, or `/` for none.
    pub(crate) display: &'static str,
    /// The members refused, as polkit refuses them.
    pub(crate) refused: Vec<&'static str>,
    /// `CanPowerOff`'s and `CanReboot`'s word.
    pub(crate) can: &'static str,
    /// Whether `Inhibit` is answered without its descriptor.
    pub(crate) no_descriptor: bool,
}

impl Said {
    /// A desktop's: the person's graphical session, every call answered.
    pub(crate) fn desktop() -> Self {
        Self {
            display: SESSION,
            refused: Vec::new(),
            can: "yes",
            no_descriptor: false,
        }
    }
}

/// The ends logind kept of the inhibitors it handed out, in order.
pub(crate) type Inhibitors = Arc<Mutex<Vec<OwnedFd>>>;

/// Whether the inhibitor whose kept end is `held` is let go: every copy of
/// the end handed out closed.
pub(crate) fn let_go(held: &OwnedFd) -> bool {
    let mut watched = [PollFd::new(held, PollFlags::IN)];
    let none = Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    atomos_syscall::event::poll(&mut watched, Some(&none)).expect("the kept end polled");
    watched[0].revents().contains(PollFlags::HUP)
}

/// logind played on `bus` as `said` says.
pub(crate) fn logind(bus: &Bus, said: &Said, inhibitors: Inhibitors) -> Peer {
    let said = said.clone();
    Peer::start(
        bus,
        &["org.freedesktop.login1"],
        Box::new(move |call| {
            let member = call.member().map_or_default(ToString::to_string);
            let body = call.body().map_or_default(<[Value]>::to_vec);
            match member.as_str() {
                refused if said.refused.contains(&refused) => {
                    Reply::Refused("org.freedesktop.DBus.Error.AccessDenied")
                }
                "Inhibit" if said.no_descriptor => Reply::Values(Vec::new()),
                "Inhibit" => {
                    let (kept, handed) =
                        std::os::unix::net::UnixStream::pair().expect("a pair of sockets");
                    inhibitors.lock().expect("the inhibitors").push(kept.into());
                    Reply::Descriptor(handed.into())
                }
                "GetUser" => Reply::Values(vec![ObjectPath::read(USER).expect("a path").into()]),
                "Get" if body.get(1).and_then(Value::string) == Some("Display") => {
                    let id = if said.display == "/" { "" } else { "c1" };
                    Reply::Values(vec![Value::Variant(Box::new(Value::Struct(vec![
                        id.into(),
                        ObjectPath::read(said.display).expect("a path").into(),
                    ])))])
                }
                "CanPowerOff" | "CanReboot" => Reply::Values(vec![said.can.into()]),
                "Terminate" | "PowerOff" | "Reboot" => Reply::Values(Vec::new()),
                _ => Reply::Refused("org.freedesktop.DBus.Error.UnknownMethod"),
            }
        }),
    )
}

/// The shell's end-session dialog played on `bus`: it opens, or refuses
/// to where `refuses`.
pub(crate) fn shell(bus: &Bus, refuses: bool) -> Peer {
    Peer::start(
        bus,
        &[SHELL],
        Box::new(move |_| {
            if refuses {
                Reply::Refused("org.freedesktop.DBus.Error.Failed")
            } else {
                Reply::Values(Vec::new())
            }
        }),
    )
}

/// A signal of the dialog's, `member`.
pub(crate) fn dialog_signal(member: &str) -> Message {
    Message::signal(DIALOG_PATH, DIALOG, member).expect("a signal")
}

/// systemd as a test plays it: what it is told kept, its watchdog the
/// test's.
pub(crate) struct Watching {
    pub(crate) told: Arc<Mutex<Vec<String>>>,
    pub(crate) watchdog: Option<Duration>,
}

impl Supervisor for Watching {
    fn tell(&mut self, state: &str) {
        self.told.lock().expect("told").push(state.to_owned());
    }

    fn watchdog(&self) -> Option<Duration> {
        self.watchdog
    }
}

/// A session, its service running.
pub(crate) struct Session {
    /// What the service says.
    pub(crate) journal: Journal,
    /// logind.
    pub(crate) logind: Peer,
    /// The ends logind kept of the inhibitors it handed out, in order.
    pub(crate) inhibitors: Inhibitors,
    /// An app, a client of the service on the session bus.
    pub(crate) app: Connection,
    /// What the service told systemd.
    pub(crate) told: Arc<Mutex<Vec<String>>>,
    /// The service's thread, until it is joined.
    pub(crate) service: Option<JoinHandle<Result<Infallible, Error>>>,
    /// The system bus.
    pub(crate) system: Bus,
    /// The session bus.
    pub(crate) bus: Bus,
}

impl Session {
    /// A session whose logind answers as `said` says, the service started
    /// and serving.
    pub(crate) fn serving(said: &Said) -> Self {
        Self::watched(said, None)
    }

    /// The same, systemd watching the service with `watchdog`.
    pub(crate) fn watched(said: &Said, watchdog: Option<Duration>) -> Self {
        Self::laid(said, watchdog, ASKED_AT_MOST)
    }

    /// The same, the person asked about the session's end for at most
    /// `asked_at_most`.
    pub(crate) fn laid(said: &Said, watchdog: Option<Duration>, asked_at_most: Duration) -> Self {
        let system = Bus::configured(
            "session-manager-system",
            Configuration::system().owning("org.freedesktop.login1"),
        );
        let session = Bus::configured("session-manager-session", Configuration::session());
        let inhibitors = Inhibitors::default();
        let logind = logind(&system, said, Arc::clone(&inhibitors));
        let places = Places {
            system_bus: system.address().to_owned(),
            session_bus: session.address().to_owned(),
            uid: UID,
            asked_at_most,
        };
        let journal = Journal::default();
        let told = Arc::new(Mutex::new(Vec::new()));
        let service = {
            let mut journal = journal.clone();
            let mut watching = Watching {
                told: Arc::clone(&told),
                watchdog,
            };
            std::thread::spawn(move || {
                let mut service = Service::start(&places, &mut journal)?;
                loop {
                    service.serve_once(&mut journal, &mut watching)?;
                }
            })
        };
        let mut app = session.connect();
        awaited("the service's name", || {
            app.name_owner(NAME, Timeout::Answer.duration())
                .is_ok_and(|owner| owner.is_some())
        });
        Self {
            journal,
            logind,
            inhibitors,
            app,
            told,
            service: Some(service),
            system,
            bus: session,
        }
    }

    /// A call of `member` of the manager's interface by `client`, with
    /// `body`.
    pub(crate) fn call_by(
        client: &mut Connection,
        member: &str,
        body: Vec<Value>,
    ) -> Result<Message, connection::Error> {
        Self::call_at(client, PATH, INTERFACE, member, body)
    }

    /// A call of `member` of `interface` at `path` by `client`.
    pub(crate) fn call_at(
        client: &mut Connection,
        path: &str,
        interface: &str,
        member: &str,
        body: Vec<Value>,
    ) -> Result<Message, connection::Error> {
        let call = Message::method_call(path, member)
            .and_then(|call| call.with_interface(interface))
            .and_then(|call| call.with_destination(NAME))
            .and_then(|call| call.with_body(body))
            .expect("a call");
        client.call(&call, Timeout::Answer.duration())
    }

    /// A call of `member` of the manager's interface by the app.
    pub(crate) fn call(
        &mut self,
        member: &str,
        body: Vec<Value>,
    ) -> Result<Message, connection::Error> {
        Self::call_by(&mut self.app, member, body)
    }

    /// The app's `Inhibit`, as GTK asks it on Wayland: its cookie.
    pub(crate) fn inhibit(&mut self, application: &str, reason: &str, flags: u32) -> u32 {
        inhibit_by(&mut self.app, application, reason, flags)
    }

    /// The service ended, as its unit's stop ends it: its result, once its
    /// buses are gone.
    pub(crate) fn ended(mut self) -> Result<Infallible, Error> {
        drop(self.bus);
        self.service
            .take()
            .expect("the service")
            .join()
            .expect("the service's thread")
    }
}

/// `client`'s `Inhibit`, as GTK asks it on Wayland: its cookie.
pub(crate) fn inhibit_by(
    client: &mut Connection,
    application: &str,
    reason: &str,
    flags: u32,
) -> u32 {
    let answer = Session::call_by(
        client,
        "Inhibit",
        vec![
            application.into(),
            0_u32.into(),
            reason.into(),
            flags.into(),
        ],
    )
    .unwrap_or_else(|error| panic!("inhibited: {}", atomos_error::said(&error)));
    match answer.body().expect("a body") {
        [Value::Uint32(cookie)] => *cookie,
        other => panic!("a cookie, not {other:?}"),
    }
}

/// The name of the error a call was refused with.
pub(crate) fn refused(answer: Result<Message, connection::Error>) -> String {
    match answer {
        Err(connection::Error::Refused { name, .. }) => name,
        other => panic!("refused, not {other:?}"),
    }
}

/// The one value an answer carries.
pub(crate) fn value(answer: Result<Message, connection::Error>) -> Value {
    match answer.expect("answered").body().expect("a body") {
        [value] => value.clone(),
        other => panic!("one value, not {other:?}"),
    }
}
