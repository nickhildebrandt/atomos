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
//!
//! Nothing here waits by the clock. The played services are the test kit's
//! stand-ins (`atomos_testkit::bus::Service`), and they and the journal
//! tell one [`Changed`] of the session's each time they did something,
//! which a test's wait looks at again; the played systemd, a [`Told`], is
//! waited on as it is told; an inhibitor let go is waited for as its kept
//! end hears the hang-up, and a bus name as the bus's `NameOwnerChanged`
//! says it. Each wait has one deadline, and says what it waited for where
//! it passes.

#![expect(
    dead_code,
    reason = "every test binary compiles all of this and none uses all of it"
)]

use std::cell::{RefCell, RefMut};
use std::convert::Infallible;
use std::os::fd::OwnedFd;
use std::sync::{Arc, Mutex, mpsc};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use atomos_dbus::connection::{self, Connection};
use atomos_dbus::matching::MatchRule;
use atomos_dbus::message::{Kind, Message};
use atomos_dbus::names::ObjectPath;
use atomos_dbus::specified::{self, BUS};
use atomos_dbus::value::Value;
use atomos_journal::entry::Entry;
use atomos_journal::message::Message as Catalogued;
use atomos_journal::notify::Told;
use atomos_journal::{Priority, Recorded, Recording, Sending};
use atomos_namespace::{ReverseDomainName, Standard};
use atomos_session_manager::ending::{ASKED_AT_MOST, DIALOG, DIALOG_PATH, SHELL};
use atomos_session_manager::interface::{INHIBITOR, NAME, PATH};
use atomos_session_manager::program::{Error, Places, Service};
use atomos_syscall::event::{PollFd, PollFlags};
use atomos_syscall::time::Timespec;
use atomos_syscall_process::Errno;
use atomos_testkit::bus::{self, Bus, Configuration};
use atomos_testkit::changed::Changed;
use atomos_testkit::timeout::Timeout;

/// The person the session is.
pub(crate) const UID: u32 = 1000;

/// Where the shell's top bar runs, of the test's own user -- the person
/// the service serves, its own --: the group of the one unit that may ask
/// the machine's suspend, power-off and restart.
pub(crate) fn panel() -> String {
    atomos_peer::unit::session_group(
        atomos_testkit::peers::own_uid(),
        &atomos_session_manager::caller::panel_unit(),
    )
}

/// Where an app of the test's own user's runs: its group.
pub(crate) fn app() -> String {
    let uid = atomos_testkit::peers::own_uid();
    format!("/user.slice/user-{uid}.slice/user@{uid}.service/app.slice/app-org.x.service")
}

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

/// What the service says, kept for the test to read by the messages'
/// identities (decision 0256): each entry heard as the service's thread
/// says it, and told.
pub(crate) struct Journal {
    /// The service's journal, as the test hears it.
    receiver: mpsc::Receiver<Recorded>,
    /// Every entry heard so far.
    kept: RefCell<Recording>,
    /// Told with each entry.
    changed: Changed,
}

/// The service's journal: each entry sent to the test's [`Journal`], then
/// told to the session's [`Changed`].
pub(crate) struct Telling {
    /// Where each entry is sent.
    sending: Sending,
    /// Told with each entry.
    changed: Changed,
}

impl Journal {
    /// A journal whose entries are told to `changed`: the service's end of
    /// it, and the test's.
    pub(crate) fn telling(changed: &Changed) -> (Telling, Self) {
        let (sender, receiver) = mpsc::channel();
        let telling = Telling {
            sending: Sending(sender),
            changed: changed.clone(),
        };
        let journal = Self {
            receiver,
            kept: RefCell::default(),
            changed: changed.clone(),
        };
        (telling, journal)
    }

    /// Every entry said so far, kept, its borrow taken.
    fn heard(&self) -> RefMut<'_, Recording> {
        let mut kept = self.kept.borrow_mut();
        kept.entries.extend(self.receiver.try_iter());
        kept
    }

    /// The texts of the entries of `message` said so far, in order.
    pub(crate) fn of(&self, message: &Catalogued) -> Vec<String> {
        self.heard()
            .of(message)
            .into_iter()
            .map(|entry| entry.text.clone())
            .collect()
    }

    /// The priorities of the entries of `message` said so far, in order.
    pub(crate) fn priorities_of(&self, message: &Catalogued) -> Vec<Priority> {
        self.heard()
            .of(message)
            .into_iter()
            .map(|entry| entry.priority)
            .collect()
    }

    /// Waits until an entry of `message` that names `datum` has been said,
    /// looked at again with each entry, within [`Timeout::Answer`].
    #[track_caller]
    pub(crate) fn awaited(&self, message: &Catalogued, datum: &str) {
        self.changed.awaited(
            &format!("{} naming {datum:?}", message.name),
            Timeout::Answer.duration(),
            || self.of(message).iter().any(|text| text.contains(datum)),
        );
    }
}

impl atomos_journal::Journal for Telling {
    fn record(&mut self, entry: &Entry<'_>) {
        atomos_journal::Journal::record(&mut self.sending, entry);
        self.changed.tell();
    }
}

/// An inhibition's interface, as a test calls it.
pub(crate) const INHIBITION: ReverseDomainName =
    ReverseDomainName::standard(Standard::Gnome, INHIBITOR);

/// What a played service answers a call.
pub(crate) enum Reply {
    /// Its answer, with this body.
    Values(Vec<Value>),
    /// Its answer, `h` 0, carrying this descriptor.
    Descriptor(OwnedFd),
    /// Its refusal, as this error.
    Refused(ReverseDomainName),
}

/// How a played service answers.
pub(crate) type Answerer = Box<dyn FnMut(&Message) -> Reply + Send>;

/// A service played on a bus: the test kit's stand-in, which owns its
/// names, answers each call as the test says, keeps every call it was
/// made, sends the signals the test hands it, and tells the session's
/// [`Changed`] of each.
pub(crate) struct Peer {
    service: bus::Service,
}

impl Peer {
    /// The service owning `names` on `bus`, answering by `answer`, telling
    /// `changed`; serving once this returns.
    pub(crate) fn start(
        bus: &Bus,
        names: &[ReverseDomainName],
        changed: &Changed,
        mut answer: Answerer,
    ) -> Self {
        let service = bus::Service::telling(
            bus,
            names,
            changed,
            move |call: &Message| {
                vec![match answer(call) {
                    Reply::Values(body) => bus::answer(call, body),
                    Reply::Descriptor(descriptor) => {
                        bus::answer(call, vec![Value::UnixFd(0)]).with_fds(vec![descriptor])
                    }
                    Reply::Refused(name) => bus::refusal(call, name, "refused by the test"),
                }]
            },
            |_: &Message| Vec::new(),
        );
        Self { service }
    }

    /// The bodies of the calls of `member` made so far, in order.
    pub(crate) fn calls(&self, member: &str) -> Vec<Vec<Value>> {
        self.service.bodies(member)
    }

    /// The paths of the calls of `member` made so far, in order.
    pub(crate) fn paths(&self, member: &str) -> Vec<String> {
        self.service
            .calls()
            .into_iter()
            .filter(|call| call.member == member)
            .map(|call| call.path)
            .collect()
    }

    /// Sends `signal`.
    pub(crate) fn emit(&self, signal: Message) {
        self.service.send(signal);
    }

    /// The service gone from the bus once this returns: its connection
    /// closed, its names let go of -- as a service that exits.
    pub(crate) fn stop(&mut self) {
        self.service.stop();
    }
}

/// How the played logind answers.
#[derive(Clone)]
pub(crate) struct Said {
    /// The user's `Display`: the session's path, or `/` for none.
    pub(crate) display: &'static str,
    /// The members refused, as polkit refuses them.
    pub(crate) refused: Vec<&'static str>,
    /// The members answered as the bus answers a call it delivered and
    /// heard nothing back for: `NoReply`.
    pub(crate) unanswered: Vec<&'static str>,
    /// `CanPowerOff`'s, `CanReboot`'s and `CanSuspend`'s word.
    pub(crate) can: &'static str,
    /// The members answered with an empty body, of no method's shape.
    pub(crate) shapeless: Vec<&'static str>,
    /// Whether `Inhibit` is answered without its descriptor.
    pub(crate) no_descriptor: bool,
    /// The member whose answer logind holds until the test lets it go.
    pub(crate) held: Option<Hold>,
}

impl Said {
    /// A desktop's: the person's graphical session, every call answered.
    pub(crate) fn desktop() -> Self {
        Self {
            display: SESSION,
            refused: Vec::new(),
            unanswered: Vec::new(),
            can: "yes",
            shapeless: Vec::new(),
            no_descriptor: false,
            held: None,
        }
    }
}

/// A member of logind's whose answer is held: logind tells the test of each
/// call of it as it comes, then answers it once the test lets it go -- tells
/// or drops the [`Holding`]'s release --, within [`Timeout::Start`], longer
/// than any wait of a test's. Meanwhile the service waits on the system bus
/// and reads nothing of the session bus.
#[derive(Clone)]
pub(crate) struct Hold {
    /// The member held.
    member: &'static str,
    /// Told as each call of it comes.
    asked: mpsc::Sender<()>,
    /// What lets its answer go.
    released: Arc<Mutex<mpsc::Receiver<()>>>,
}

/// The test's end of a [`Hold`].
pub(crate) struct Holding {
    /// Told as each call of the member comes.
    pub(crate) asked: mpsc::Receiver<()>,
    /// Told, or dropped, to let an answer go.
    pub(crate) release: mpsc::Sender<()>,
}

impl Hold {
    /// `member` held, and the test's end of it.
    pub(crate) fn of(member: &'static str) -> (Self, Holding) {
        let (asked, told) = mpsc::channel();
        let (release, released) = mpsc::channel();
        (
            Self {
                member,
                asked,
                released: Arc::new(Mutex::new(released)),
            },
            Holding {
                asked: told,
                release,
            },
        )
    }

    /// The answer to a call of `member` held, where it is the member held,
    /// until the test lets it go.
    fn waited(&self, member: &str) {
        if member != self.member {
            return;
        }
        let _ = self.asked.send(());
        let _ = self
            .released
            .lock()
            .expect("the release")
            .recv_timeout(Timeout::Start.duration());
    }
}

/// The ends logind kept of the inhibitors it handed out, in order.
pub(crate) type Inhibitors = Arc<Mutex<Vec<OwnedFd>>>;

/// Whether the inhibitor whose kept end is `held` is let go: every copy of
/// the end handed out closed -- now, without waiting.
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own wait for its peer's descriptor, granted by its file (ci/owners.tsv, decision 0149)"
)]
pub(crate) fn let_go(held: &OwnedFd) -> bool {
    let mut watched = [PollFd::new(held, PollFlags::IN)];
    let none = Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    atomos_syscall::event::poll(&mut watched, Some(&none)).expect("the kept end polled");
    watched[0].revents().contains(PollFlags::HUP)
}

/// Waits until each inhibitor `which` names, by its place among those
/// logind handed out, is let go: until its kept end hears the hang-up,
/// within [`Timeout::Answer`].
///
/// # Panics
///
/// Where one is held still by then, saying `what` was waited for.
#[track_caller]
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own wait for its peer's descriptor, granted by its file (ci/owners.tsv, decision 0149)"
)]
pub(crate) fn awaited_let_go(inhibitors: &Inhibitors, which: &[usize], what: &str) {
    // Copies of the kept ends, waited on without the lock, which logind's
    // thread takes to hand out the next.
    let kept: Vec<OwnedFd> = {
        let inhibitors = inhibitors.lock().expect("the inhibitors");
        which
            .iter()
            .map(|at| inhibitors[*at].try_clone().expect("a copy of the kept end"))
            .collect()
    };
    // Each waited for in turn: all are let go once the last is.
    let deadline = Instant::now() + Timeout::Answer.duration();
    for end in &kept {
        loop {
            let mut watched = [PollFd::new(end, PollFlags::IN)];
            let left = Timespec::from(deadline.saturating_duration_since(Instant::now()));
            match atomos_syscall::event::poll(&mut watched, Some(&left)) {
                Ok(_) if watched[0].revents().contains(PollFlags::HUP) => break,
                Ok(_) | Err(Errno::INTR) => assert!(
                    Instant::now() < deadline,
                    "waited {:?} in vain for {what}",
                    Timeout::Answer.duration()
                ),
                Err(error) => panic!("the kept ends polled: {}", atomos_error::said(&error)),
            }
        }
    }
}

/// logind played on `bus` as `said` says, telling `changed`.
/// The test kit's logind has none of the members the service ends a
/// session by yet; roadmap M0.315 moves them there, and this answerer goes.
pub(crate) fn logind(bus: &Bus, changed: &Changed, said: &Said, inhibitors: Inhibitors) -> Peer {
    let said = said.clone();
    Peer::start(
        bus,
        &[ReverseDomainName::standard(
            Standard::FreeDesktop,
            "org.freedesktop.login1",
        )],
        changed,
        Box::new(move |call| {
            let member = call.member().map_or_default(ToString::to_string);
            let body = call.body().map_or_default(<[Value]>::to_vec);
            if let Some(hold) = &said.held {
                hold.waited(&member);
            }
            match member.as_str() {
                refused if said.refused.contains(&refused) => {
                    Reply::Refused(specified::ACCESS_DENIED)
                }
                unanswered if said.unanswered.contains(&unanswered) => {
                    Reply::Refused(specified::NO_REPLY)
                }
                shapeless if said.shapeless.contains(&shapeless) => Reply::Values(Vec::new()),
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
                "CanPowerOff" | "CanReboot" | "CanSuspend" => Reply::Values(vec![said.can.into()]),
                "Terminate" | "PowerOff" | "Reboot" | "Suspend" => Reply::Values(Vec::new()),
                _ => Reply::Refused(specified::UNKNOWN_METHOD),
            }
        }),
    )
}

/// The shell's end-session dialog played on `session`'s bus: it opens, or
/// refuses to where `refuses`.
pub(crate) fn shell(session: &Session, refuses: bool) -> Peer {
    Peer::start(
        &session.bus,
        &[const { ReverseDomainName::atomos(SHELL) }],
        &session.changed,
        Box::new(move |_| {
            if refuses {
                Reply::Refused(specified::FAILED)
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

/// A session, its service running.
pub(crate) struct Session {
    /// Where everything the test waits on but systemd is told: logind, the
    /// dialogs and the journal.
    pub(crate) changed: Changed,
    /// What the service says.
    pub(crate) journal: Journal,
    /// logind.
    pub(crate) logind: Peer,
    /// The ends logind kept of the inhibitors it handed out, in order.
    pub(crate) inhibitors: Inhibitors,
    /// An app, a client of the service on the session bus.
    pub(crate) app: Connection,
    /// systemd, as the service tells it.
    pub(crate) told: Told,
    /// The service's thread, until it is joined.
    pub(crate) service: Option<JoinHandle<Result<Infallible, Error>>>,
    /// The system bus.
    pub(crate) system: Bus,
    /// The session bus.
    pub(crate) bus: Bus,
    /// The directory of the control groups and logind's records the
    /// service judges a caller by: the test's own process, every client's,
    /// is placed in it.
    pub(crate) roots: tempfile::TempDir,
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
        Self::made(said, watchdog, asked_at_most, Configuration::session())
    }

    /// A session whose logind answers as `said` says and whose session bus
    /// is `session_bus`, the service started and serving.
    pub(crate) fn on(said: &Said, session_bus: Configuration) -> Self {
        Self::made(said, None, ASKED_AT_MOST, session_bus)
    }

    /// The session [`Session::laid`] says, its session bus `session_bus`.
    fn made(
        said: &Said,
        watchdog: Option<Duration>,
        asked_at_most: Duration,
        session_bus: Configuration,
    ) -> Self {
        let system = Bus::configured(
            "session-manager-system",
            Configuration::system().owning("org.freedesktop.login1"),
        );
        let session = Bus::configured("session-manager-session", session_bus);
        let changed = Changed::new();
        let inhibitors = Inhibitors::default();
        let logind = logind(&system, &changed, said, Arc::clone(&inhibitors));
        let roots = tempfile::tempdir().expect("a directory of control groups");
        let places = Places {
            system_bus: system.address().to_owned(),
            session_bus: session.address().to_owned(),
            uid: UID,
            asked_at_most,
            roots: rooted(roots.path()),
        };
        placed(roots.path(), &panel());
        let (mut telling, journal) = Journal::telling(&changed);
        let told = watchdog.map_or_else(Told::default, Told::watched);
        let service = {
            let mut systemd = told.clone();
            std::thread::spawn(move || {
                let mut service = Service::start(&places, &mut telling)?;
                loop {
                    service.serve_once(&mut telling, &mut systemd)?;
                }
            })
        };
        owned(&session, NAME.word());
        let app = session.connect();
        Self {
            changed,
            journal,
            logind,
            inhibitors,
            app,
            told,
            service: Some(service),
            system,
            bus: session,
            roots,
        }
    }

    /// Every client of the session, the test's own process, placed in the
    /// control group `group` alone.
    pub(crate) fn placed(&self, group: &str) {
        placed(self.roots.path(), group);
    }

    /// Waits until `done` holds, looked at again as each thing the test
    /// waits on is told, within [`Timeout::Answer`]; says `what` where it
    /// never does.
    #[track_caller]
    pub(crate) fn awaited(&self, what: &str, done: impl FnMut() -> bool) {
        self.changed.awaited(what, Timeout::Answer.duration(), done);
    }

    /// A call of `member` of the manager's interface by `client`, with
    /// `body`.
    pub(crate) fn call_by(
        client: &mut Connection,
        member: &str,
        body: Vec<Value>,
    ) -> Result<Message, connection::Error> {
        Self::call_at(client, PATH, NAME, member, body)
    }

    /// A call of `member` of `interface` at `path` by `client`.
    pub(crate) fn call_at(
        client: &mut Connection,
        path: &str,
        interface: ReverseDomainName,
        member: &str,
        body: Vec<Value>,
    ) -> Result<Message, connection::Error> {
        let call = Message::method_call(path, member)
            .and_then(|call| call.with_interface(interface))
            .and_then(|call| call.with_destination(NAME.word()))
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

/// The files a judgment of a caller reads, under `directory`.
pub(crate) fn rooted(directory: &std::path::Path) -> atomos_peer::Roots {
    atomos_peer::Roots {
        groups: directory.join("cgroup"),
        users: directory.join("users"),
        sessions: directory.join("sessions"),
    }
}

/// The test's own process placed in the control group `group` alone, the
/// files under `directory`: every other group taken away.
pub(crate) fn placed(directory: &std::path::Path, group: &str) {
    let groups = rooted(directory).groups;
    if groups.exists() {
        std::fs::remove_dir_all(&groups).expect("the groups taken away");
    }
    atomos_testkit::peers::listed(
        &atomos_testkit::peers::Written {
            groups,
            users: directory.join("users"),
            sessions: directory.join("sessions"),
        },
        group,
        &[std::process::id()],
    );
}

/// Waits until `name` has an owner on `bus`, as the bus's
/// `NameOwnerChanged` says it, within [`Timeout::Start`]: on a connection
/// of its own, which matches the bus's word before it asks, so that an
/// owner taken in between is said either way.
///
/// # Panics
///
/// Where it has none by then, saying so.
#[track_caller]
pub(crate) fn owned(bus: &Bus, name: &str) {
    let patience = Timeout::Start.duration();
    let deadline = Instant::now() + patience;
    let mut watcher = bus.connect();
    let rule = MatchRule::new()
        .kind(Kind::Signal)
        .sender(BUS.word())
        .and_then(|rule| rule.member("NameOwnerChanged"))
        .and_then(|rule| rule.argument(0, name))
        .expect("a rule");
    watcher.add_match(&rule, patience).expect("matched");
    let mut held = watcher
        .name_owner(name, patience)
        .unwrap_or_else(|error| panic!("{name}'s owner: {}", atomos_error::said(&error)))
        .is_some();
    while !held {
        let left = deadline.saturating_duration_since(Instant::now());
        let said = watcher
            .receive(left)
            .unwrap_or_else(|error| panic!("{name}'s owner: {}", atomos_error::said(&error)))
            .unwrap_or_else(|| panic!("waited {patience:?} in vain for {name}'s owner"));
        held = said.member().map(AsRef::as_ref) == Some("NameOwnerChanged")
            && said
                .body()
                .ok()
                .and_then(|body| body.get(2)?.string().map(|owner| !owner.is_empty()))
                == Some(true);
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

/// The name and the text of the error a call was refused with.
pub(crate) fn refused_with(answer: Result<Message, connection::Error>) -> (String, String) {
    match answer {
        Err(connection::Error::Refused { name, text }) => (name, text),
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
