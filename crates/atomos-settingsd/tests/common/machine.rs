// SPDX-License-Identifier: GPL-3.0-or-later

//! A machine laid out for the daemon: its two buses, logind and systemd
//! and a notification server played on them, the power service on a
//! socket, the compositor over a socket pair, backlights in a directory --
//! and the daemon itself on a thread, served until it ends.

use std::convert::Infallible;
use std::os::unix::net::UnixListener;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::thread::JoinHandle;
use std::time::Duration;

use atomos_dbus::connection::{self, Connection, QUEUED_BYTES};
use atomos_dbus::message::Message;
use atomos_dbus::value::Value;
use atomos_journal::message::settingsd::SETTINGSD_SERVING;
use atomos_journal::notify::Told;
use atomos_namespace::ReverseDomainName;
use atomos_settingsd::interface::{INTERFACE, NAME, PATH};
use atomos_settingsd::lock::{
    CHANGED, COMPOSITOR, INTERFACE as LOCK, LOCKED, PATH as COMPOSITOR_PATH,
};
use atomos_settingsd::program::{Daemon, Error, Pace, Places};
use atomos_syscall_process::replacement::{Existing, Name, moved};
use atomos_testkit::bus::{Call, Service, answer};
use atomos_testkit::logind::{Inhibitor, Logind};
use atomos_testkit::peers::{listed, own_uid, session, written};
use atomos_testkit::timeout::Timeout;

use super::bus::{self, Bus};
use super::compositor::{Compositor, Offered, Order};
use super::logind::{self, Losses, Lost, Said};
use super::power::Power;
use super::sound::{Graph, Sound};
use super::{Journal, Outcome};

/// The name the notification server owns, which its stand-in takes.
const NOTIFICATIONS: ReverseDomainName = atomos_settingsd::notices::SERVER;

/// The daemon's waits in a test: a fifth of a second shown, the sound
/// server asked again after a twentieth and at most a tenth, its answer
/// waited for a fifth.
pub(crate) const PACE: Pace = Pace {
    shown: Duration::from_millis(200),
    retry_first: Duration::from_millis(50),
    retry_longest: Duration::from_millis(100),
    answer: Duration::from_millis(200),
};

/// The power service's socket, at `power` in the machine's directory.
pub(crate) enum Socket {
    /// Nothing the machine lays there: none, until the test puts one
    /// there itself.
    Left,
    /// Bound and listening, as systemd holds it from `sockets.target` on,
    /// no service started on it yet: in [`Machine::held`].
    Held,
    /// The power service played on it.
    Served,
}

/// The person the daemon acts for.
pub(crate) const UID: u32 = 1000;

/// How the machine is laid out.
#[expect(
    clippy::struct_excessive_bools,
    reason = "each a part of the machine a test leaves out or breaks on its own"
)]
pub(crate) struct Setup {
    /// What logind and systemd say.
    pub(crate) said: Said,
    /// What the compositor offers.
    pub(crate) offered: Offered,
    /// The power service's socket at the start.
    pub(crate) power: Socket,
    /// Whether a notification server is there.
    pub(crate) notifications: bool,
    /// The backlights: name, type, maximum and level of each.
    pub(crate) backlights: Vec<(&'static str, &'static str, u32, u32)>,
    /// Whether the daemon's name is held by another when it starts.
    pub(crate) taken: bool,
    /// Whether the session bus can be reached.
    pub(crate) session_reachable: bool,
    /// Whether the compositor is gone before the daemon asks it anything.
    pub(crate) compositor_gone: bool,
    /// How long systemd waits to hear the daemon is alive, where it
    /// watches.
    pub(crate) watchdog: Option<Duration>,
    /// Whether Bluetooth is served, at [`BLUETOOTH`] in the machine's
    /// directory, its callers' control groups read under [`PROCESSES`]
    /// there.
    pub(crate) bluetooth: bool,
    /// The sound server.
    pub(crate) sound: Sounding,
    /// Who holds the compositor's name and says the lock.
    pub(crate) lock: Holder,
}

/// Who holds the compositor's name on the session bus, saying the lock:
/// the test's own process each time, which the files under the machine's
/// roots place.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Holder {
    /// The leader of the person's desktop session: the compositor.
    Leader,
    /// A process of the session's scope that is not its leader: one the
    /// compositor started.
    Member,
    /// A process of a unit of the person's own service manager, outside
    /// the session.
    PersonUnit,
    /// Nobody.
    Absent,
}

/// The sound server of a machine.
pub(crate) enum Sounding {
    /// No runtime directory names a place for it.
    Unnamed,
    /// Its runtime directory, [`SOUND`] in the machine's directory, holds no
    /// socket.
    Absent,
    /// One is played there, holding the graph.
    Played(Graph),
}

/// The runtime directory the sound daemon listens in, in the machine's
/// directory.
pub(crate) const SOUND: &str = "runtime";

/// Where Bluetooth is served, in the machine's directory.
pub(crate) const BLUETOOTH: &str = "runtime/atomos-settingsd/de.ts13.atomos.Bluetooth";

/// Where the callers' control groups are read, in the machine's
/// directory: `/proc`'s place.
pub(crate) const PROCESSES: &str = "processes";

impl Setup {
    /// A laptop's: one firmware backlight of 1000 levels at 505, half way
    /// above its floor of 10, the power
    /// service and a notification server there, a compositor with the idle
    /// notifier.
    pub(crate) fn laptop() -> Self {
        Self {
            said: Said::laptop(),
            offered: Offered {
                seat: true,
                notifier: true,
            },
            power: Socket::Served,
            notifications: true,
            backlights: vec![("intel_backlight", "firmware", 1000, 505)],
            taken: false,
            session_reachable: true,
            compositor_gone: false,
            watchdog: None,
            bluetooth: false,
            sound: Sounding::Unnamed,
            lock: Holder::Leader,
        }
    }
}

/// The machine, its daemon running.
pub(crate) struct Machine {
    /// The daemon's journal.
    pub(crate) journal: Journal,
    /// logind.
    pub(crate) logind: Logind,
    /// systemd.
    pub(crate) systemd: Service,
    /// The loss logind's next `SetBrightness` causes, where one is to come.
    pub(crate) losses: Losses,
    /// The notification server, where there is one.
    pub(crate) notifications: Option<Service>,
    /// The power service, where it is there.
    pub(crate) power: Option<Power>,
    /// The power service's socket as systemd holds it, no service started
    /// on it, where the machine was laid out so ([`Socket::Held`]).
    pub(crate) held: Option<UnixListener>,
    /// The compositor.
    pub(crate) compositor: Compositor,
    /// A client of the daemon on the session bus.
    pub(crate) client: Connection,
    /// The machine's directory: its devices by class -- the backlights
    /// beneath `backlight` -- and the power service's socket.
    pub(crate) directory: atomos_testkit::shallow::Directory,
    daemon: Option<JoinHandle<Result<Infallible, Error>>>,
    /// The system bus.
    pub(crate) system: Bus,
    /// The session bus.
    pub(crate) session: Bus,
    /// systemd, as the daemon tells it.
    pub(crate) told: Told,
    /// The sound server, where one is played.
    pub(crate) sound: Option<Sound>,
    /// How many rounds the daemon's loop has gone: one a wake.
    pub(crate) rounds: Arc<AtomicUsize>,
    /// The compositor's lock as its stand-in answers it, and the stand-in,
    /// where somebody holds its name.
    pub(crate) lock: (Arc<AtomicBool>, Option<Service>),
}

impl Socket {
    /// The socket laid at `place` as this says: the power service played
    /// on it, or the listener that holds it unanswered.
    fn laid(&self, place: &std::path::Path) -> (Option<Power>, Option<UnixListener>) {
        match self {
            Self::Left => (None, None),
            Self::Held => (
                None,
                Some(UnixListener::bind(place).expect("the power service's socket")),
            ),
            Self::Served => (Some(Power::start(place)), None),
        }
    }
}

/// logind's directory of the people under `directory`, holding the
/// person's record, naming their display session as the played logind
/// `said` says.
fn people(directory: &std::path::Path, said: &Said) -> std::path::PathBuf {
    let users = directory.join("users");
    std::fs::create_dir_all(&users).expect("logind's directory of the people");
    let display = said
        .logind
        .users
        .iter()
        .find(|user| user.uid == UID)
        .and_then(|user| user.display.as_deref())
        .map_or_default(|id| format!("DISPLAY={id}\n"));
    std::fs::write(
        users.join(UID.to_string()),
        format!("NAME=ada\nSTATE=active\n{display}"),
    )
    .expect("logind's record of the person");
    users
}

/// The daemon's thread's end, told to the journal's waits when dropped.
struct Ending(Journal);

impl Drop for Ending {
    fn drop(&mut self) {
        self.0.end();
    }
}

impl Machine {
    /// The machine laid out as `setup` says, the daemon started on it --
    /// and not waited for.
    pub(crate) fn start(mut setup: Setup) -> Self {
        // The kit's directory (§5d rule 31), whose path is short wherever
        // it lies: the power service's, the sound server's and Bluetooth's
        // sockets are bound below it.
        let directory = atomos_testkit::shallow::directory("settingsd-machine")
            .expect("a directory of the test's own");
        let classes = directory.path().join("classes");
        let backlights = classes.join("backlight");
        std::fs::create_dir_all(&backlights).expect("the backlights' directory");
        for (name, kind, max, level) in &setup.backlights {
            super::backlight(&backlights, name, kind, *max, *level);
        }
        setup.said.logind.classes = Some(classes);
        let system = bus::logind_and_systemd_s_bus();
        let session = bus::the_person_s_session_bus();
        let losses = Losses::default();
        let logind = logind::logind(&system, &setup.said, &losses);
        let systemd = logind::systemd(&system, &setup.said);
        let notifications = setup.notifications.then(|| notification_server(&session));
        let power_place = directory.path().join("power");
        let (power, held) = setup.power.laid(&power_place);
        let sound_place = directory.path().join(SOUND);
        let (sound_named, sound) = match setup.sound {
            Sounding::Unnamed => (None, None),
            Sounding::Absent => (Some(sound_place), None),
            Sounding::Played(graph) => (
                Some(sound_place.clone()),
                Some(Sound::start(&sound_place, graph)),
            ),
        };
        let (compositor, stream) = Compositor::start(setup.offered);
        let peers = peers(directory.path(), setup.lock);
        let locked = Arc::new(AtomicBool::new(false));
        let lock_holder =
            (setup.lock != Holder::Absent).then(|| compositor_lock(&session, &locked));
        if setup.compositor_gone {
            compositor.order(Order::End);
        }
        let mut client = session.connect();
        if setup.taken {
            let owned = client
                .request_name(NAME, 4, Timeout::Answer.duration())
                .expect("the name");
            assert_eq!(owned, 1, "the name taken first");
        }
        let places = Places {
            system_bus: system.address().to_owned(),
            session_bus: if setup.session_reachable {
                session.address().to_owned()
            } else {
                "unix:path=/nonexistent/atomos-settingsd/bus".to_owned()
            },
            power: power_place,
            backlights,
            compositor: Some(stream),
            bluetooth: setup.bluetooth.then(|| atomos_settingsd::bluetooth::Place {
                socket: directory.path().join(BLUETOOTH),
                processes: directory.path().join(PROCESSES),
            }),
            sound: sound_named,
            uid: UID,
            users: people(directory.path(), &setup.said),
            peers,
        };
        let journal = Journal::default();
        let told = setup.watchdog.map_or_else(Told::default, Told::watched);
        let rounds = Arc::new(AtomicUsize::new(0));
        let daemon = {
            let rounds = Arc::clone(&rounds);
            let mut journal = journal.clone();
            let mut telling = told.clone();
            std::thread::spawn(move || {
                // Told to every wait on the journal as the thread ends,
                // with an error, a panic or none.
                let _ending = Ending(journal.clone());
                let mut daemon = Daemon::start(places, PACE, &mut journal)?;
                loop {
                    daemon.serve_once(&mut journal, &mut telling)?;
                    // Ordering: Relaxed -- a count of rounds whose own value is all a test reads;
                    // it publishes no other data.
                    rounds.fetch_add(1, Ordering::Relaxed);
                }
            })
        };
        Self {
            journal,
            logind,
            systemd,
            losses,
            notifications,
            power,
            held,
            compositor,
            client,
            directory,
            daemon: Some(daemon),
            system,
            session,
            told,
            sound,
            rounds,
            lock: (locked, lock_holder),
        }
    }

    /// The machine laid out as `setup` says, its daemon serving. Where it
    /// did not come to serve, the failure says all the daemon said, and
    /// why its thread ended -- its error, or its panic -- or, where it still
    /// runs, every call logind, systemd and the notification server were
    /// asked and answered, in order, and the idle notifications the
    /// compositor was asked for. The bus's own calls (`AddMatch`,
    /// `GetNameOwner`, `RequestName`) no stand-in answers, and none is
    /// listed.
    pub(crate) fn serving(setup: Setup) -> Self {
        let mut machine = Self::start(setup);
        match machine
            .journal
            .said_unless_ended(&SETTINGSD_SERVING, "serving de.ts13.atomos.SettingsDaemon")
        {
            Outcome::Said => machine,
            Outcome::Ended => {
                let daemon = machine.daemon.take().expect("the daemon ran");
                let why = match daemon.join() {
                    Ok(Err(error)) => format!("with {}", atomos_error::said(&error)),
                    Ok(Ok(never)) => match never {},
                    Err(panic) => format!(
                        "by a panic: {}",
                        panic
                            .downcast_ref::<String>()
                            .map(String::as_str)
                            .or_else(|| panic.downcast_ref::<&str>().copied())
                            .unwrap_or("of no words")
                    ),
                };
                panic!(
                    "the daemon ended before it served, {why}; all it said: {}",
                    machine.journal.text()
                )
            }
            Outcome::Running => panic!(
                "the daemon still runs and has not served within {:?}; all it said: {}; \
                 logind was asked {:?}, systemd {:?}, the notification server {:?}; the \
                 compositor was asked for idle notifications of {:?} ms",
                Timeout::Answer.duration(),
                machine.journal.text(),
                members(&machine.logind.calls()),
                members(&machine.systemd.calls()),
                machine
                    .notifications
                    .as_ref()
                    .map(|server| members(&server.calls())),
                machine.compositor.asked()
            ),
        }
    }

    /// Why the daemon ended, waited for.
    pub(crate) fn ended(&mut self) -> Error {
        let daemon = self.daemon.take().expect("the daemon ran");
        match daemon.join().expect("the daemon's thread") {
            Err(error) => error,
            Ok(never) => match never {},
        }
    }

    /// logind's block inhibitors made `inhibitors` -- what each holds
    /// back, and whose -- and its `BlockInhibited` announced.
    pub(crate) fn inhibit(&self, inhibitors: &[(&str, u32)]) {
        self.logind.set_inhibitors(
            inhibitors
                .iter()
                .map(|(what, uid)| Inhibitor::block(what, *uid))
                .collect(),
        );
    }

    /// The next `SetBrightness` answered behind a flood that loses `lost`.
    pub(crate) fn lose(&self, lost: Lost) {
        *self.losses.lock().expect("the loss") = Some(lost);
    }

    /// The backlight `name`'s directory.
    fn backlight(&self, name: &str) -> std::path::PathBuf {
        self.directory
            .path()
            .join("classes")
            .join("backlight")
            .join(name)
    }

    /// The panel's level set to `level` by another than the daemon -- keys
    /// the firmware handles --, written whole at once as the kernel's
    /// attribute is.
    pub(crate) fn moved(&self, name: &str, level: u32) {
        let place = self.backlight(name);
        std::fs::write(place.join("brightness.new"), format!("{level}\n")).expect("the level");
        // Over the level said before.
        moved(
            Name::path(&place.join("brightness.new")),
            Name::path(&place.join("brightness")),
            Existing::Replaced,
        )
        .expect("the level");
    }

    /// The panel's level, as its file says it.
    pub(crate) fn level(&self, name: &str) -> u32 {
        let text =
            std::fs::read_to_string(self.backlight(name).join("brightness")).expect("the level");
        text.trim().parse().expect("a number")
    }

    /// The daemon's `member` called with `body` by the client.
    pub(crate) fn call(
        &mut self,
        interface: ReverseDomainName,
        member: &str,
        body: Vec<Value>,
    ) -> Result<Message, connection::Error> {
        let call = Message::method_call(PATH, member)
            .and_then(|call| call.with_interface(interface))
            .and_then(|call| call.with_destination(NAME.word()))
            .and_then(|call| call.with_body(body))
            .expect("a call");
        self.client.call(&call, Timeout::Answer.duration())
    }

    /// The daemon's property `name`, as the client reads it.
    pub(crate) fn property(&mut self, name: &str) -> Value {
        self.client
            .property(
                NAME.word(),
                PATH,
                INTERFACE,
                name,
                Timeout::Answer.duration(),
            )
            .expect("the property")
    }

    /// The bodies of the notification server's calls of `member`.
    pub(crate) fn notified(&self, member: &str) -> Vec<Vec<Value>> {
        self.notifications
            .as_ref()
            .map_or_default(|server| server.bodies(member))
    }
}

impl Drop for Machine {
    fn drop(&mut self) {
        // The buses gone end the daemon, whose thread is then joined.
        self.system.stop();
        self.session.stop();
        if let Some(daemon) = self.daemon.take() {
            let _ = daemon.join();
        }
    }
}

/// A notification server on `bus`: each notification given the next
/// number, each withdrawal answered.
fn notification_server(bus: &Bus) -> Service {
    let next = AtomicU32::new(1);
    Service::start(bus, &[NOTIFICATIONS], move |call| {
        let body = match call.member().map(AsRef::as_ref) {
            // Ordering: Relaxed -- a sequence that only makes the notification numbers unique;
            // nothing else is published through it.
            Some("Notify") => vec![next.fetch_add(1, Ordering::Relaxed).into()],
            _ => Vec::new(),
        };
        vec![answer(call, body)]
    })
}

/// The members of `calls`, in order.
fn members(calls: &[Call]) -> Vec<String> {
    calls.iter().map(|call| call.member.clone()).collect()
}

/// The control groups and logind's records of the sessions under
/// `directory`, placing the test's own process as `holder` says: the
/// person's display session `c1` of the test's user, of the desktop's
/// kind, open, led by the test's process or by another.
fn peers(directory: &std::path::Path, holder: Holder) -> atomos_peer::Roots {
    let uid = own_uid();
    let pid = std::process::id();
    let written = written(&directory.join("peers"), (uid, 0), &[], Some("active"));
    let (leader, members) = match holder {
        Holder::Leader | Holder::Absent => (pid, vec![pid]),
        // Another process leads it: the first.
        Holder::Member => (1, vec![1, pid]),
        Holder::PersonUnit => (1, vec![1]),
    };
    session(
        &written,
        "c1",
        uid,
        &format!("CLASS=user\nSERVICE=atomos-desktop\nLEADER={leader}\nSTATE=active\n"),
        &members,
    );
    if holder == Holder::PersonUnit {
        listed(
            &written,
            &atomos_peer::group_of(
                uid,
                &atomos_peer::UserUnit {
                    slice: "app.slice",
                    name: "atomos-impostor.service",
                },
            ),
            &[pid],
        );
    }
    atomos_peer::Roots {
        groups: written.groups,
        users: written.users,
        sessions: written.sessions,
    }
}

/// The compositor's lock played on `bus`: its name held, `Locked`
/// answered as `locked` is.
fn compositor_lock(bus: &Bus, locked: &Arc<AtomicBool>) -> Service {
    let locked = Arc::clone(locked);
    Service::start(bus, &[COMPOSITOR], move |call| {
        let body = match call.member().map(AsRef::as_ref) {
            // Ordering: Relaxed -- the flag alone is read, and it publishes no
            // other data: the bus orders the call after the store that set it.
            Some(LOCKED) => vec![locked.load(Ordering::Relaxed).into()],
            _ => Vec::new(),
        };
        vec![answer(call, body)]
    })
}

impl Machine {
    /// The compositor's name taken on the session's bus, where nobody held
    /// it, its lock as last said.
    pub(crate) fn compositor_appears(&mut self) {
        self.lock.1 = Some(compositor_lock(&self.session, &self.lock.0));
    }

    /// The compositor's name and the notification server's held by one
    /// stand-in in place of the two, which answers the next `Notify` behind
    /// a flood: a unicast signal to the caller as large as all it keeps
    /// while its call waits, then the lock's change to locked, let go
    /// behind it, then the answer -- every one of them of the one
    /// connection, in that order. Its name taken anew, the compositor is
    /// judged and asked again, as where another took the name.
    pub(crate) fn lock_lost_behind_a_notice(&mut self) {
        self.notifications = None;
        self.lock.1 = None;
        let locked = Arc::clone(&self.lock.0);
        let mut lost = false;
        let both = Service::start(&self.session, &[COMPOSITOR, NOTIFICATIONS], move |call| {
            match call.member().map(AsRef::as_ref) {
                // Ordering: Relaxed -- the flag alone is read, and it
                // publishes no other data.
                Some(LOCKED) => vec![answer(call, vec![locked.load(Ordering::Relaxed).into()])],
                Some("Notify") if !lost => {
                    lost = true;
                    // Ordering: Relaxed -- the flag alone is written; the
                    // daemon reads it by asking, after the answer below.
                    locked.store(true, Ordering::Relaxed);
                    let caller = call.sender().map(ToString::to_string).expect("a caller");
                    // The first message queued is kept whatever its size;
                    // whatever comes behind it, while the call waits, is
                    // let go.
                    let flood = Message::signal(
                        COMPOSITOR_PATH,
                        atomos_namespace::name!("Test", "Flood"),
                        "Flood",
                    )
                    .and_then(|signal| signal.with_destination(&caller))
                    .and_then(|signal| signal.with_body(vec!["x".repeat(QUEUED_BYTES).into()]))
                    .expect("a signal");
                    let changed = Message::signal(COMPOSITOR_PATH, LOCK, CHANGED)
                        .and_then(|signal| signal.with_body(vec![true.into()]))
                        .expect("a signal");
                    vec![flood, changed, answer(call, vec![1_u32.into()])]
                }
                Some("Notify") => vec![answer(call, vec![2_u32.into()])],
                _ => vec![answer(call, Vec::new())],
            }
        });
        self.lock.1 = Some(both);
    }

    /// The compositor's lock `locked` from now on, its change signalled.
    pub(crate) fn lock_said(&self, locked: bool) {
        // Ordering: Relaxed -- the flag alone is written, and it publishes no
        // other data: the signal sent after it orders what the daemon asks.
        self.lock.0.store(locked, Ordering::Relaxed);
        let signal = Message::signal(COMPOSITOR_PATH, LOCK, CHANGED)
            .and_then(|signal| signal.with_body(vec![locked.into()]))
            .expect("a signal");
        self.lock
            .1
            .as_ref()
            .expect("the compositor's lock")
            .send(signal);
    }
}
