// SPDX-License-Identifier: GPL-3.0-or-later

//! A machine laid out for the daemon: its two buses, logind and systemd
//! and a notification server played on them, the power service on a
//! socket, the compositor over a socket pair, backlights in a directory --
//! and the daemon itself on a thread, served until it ends.

use std::convert::Infallible;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use atomos_dbus::connection::{self, Connection};
use atomos_dbus::matching::MatchRule;
use atomos_dbus::message::{Kind, Message};
use atomos_dbus::value::Value;
use atomos_journal::notify::Supervisor;
use atomos_settingsd::interface::{INTERFACE, NAME, PATH};
use atomos_settingsd::program::{Daemon, Error, Pace, Places};
use atomos_testkit::timeout::Timeout;

use super::Journal;
use super::bus::{self, Bus};
use super::compositor::{Compositor, Offered, Order};
use super::logind::{self, Said};
use super::peer::{Peer, Reply};
use super::power::Power;

/// The daemon's waits in a test: a fifth of a second shown, the power
/// service asked again after a twentieth and at most a tenth.
pub(crate) const PACE: Pace = Pace {
    shown: Duration::from_millis(200),
    retry_first: Duration::from_millis(50),
    retry_longest: Duration::from_millis(100),
};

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
    /// Whether the power service is there at the start.
    pub(crate) power: bool,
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
}

/// Where Bluetooth is served, in the machine's directory.
pub(crate) const BLUETOOTH: &str = "runtime/atomos-settingsd/org.atomos.Bluetooth";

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
            power: true,
            notifications: true,
            backlights: vec![("intel_backlight", "firmware", 1000, 505)],
            taken: false,
            session_reachable: true,
            compositor_gone: false,
            watchdog: None,
            bluetooth: false,
        }
    }
}

/// The machine, its daemon running.
pub(crate) struct Machine {
    /// The daemon's journal.
    pub(crate) journal: Journal,
    /// What logind and systemd say, changed as the test has them change.
    pub(crate) said: Said,
    /// logind and systemd.
    pub(crate) logind: Peer,
    /// The notification server, where there is one.
    pub(crate) notifications: Option<Peer>,
    /// The power service, where it is there.
    pub(crate) power: Option<Power>,
    /// The compositor.
    pub(crate) compositor: Compositor,
    /// A client of the daemon on the session bus.
    pub(crate) client: Connection,
    /// The machine's directory: its backlights and the power service's
    /// socket.
    pub(crate) directory: tempfile::TempDir,
    daemon: Option<JoinHandle<Result<Infallible, Error>>>,
    /// The system bus.
    pub(crate) system: Bus,
    /// The session bus.
    pub(crate) session: Bus,
    /// What the daemon told systemd, in order.
    pub(crate) told: Arc<Mutex<Vec<String>>>,
}

/// systemd as a test plays it: what it is told kept, its watchdog the
/// test's.
struct Watching {
    told: Arc<Mutex<Vec<String>>>,
    watchdog: Option<Duration>,
}

impl Supervisor for Watching {
    fn tell(&mut self, state: &str) {
        self.told.lock().expect("told").push(state.to_owned());
    }

    fn watchdog(&self) -> Option<Duration> {
        self.watchdog
    }
}

impl Machine {
    /// The machine laid out as `setup` says, the daemon started on it --
    /// and not waited for.
    pub(crate) fn start(mut setup: Setup) -> Self {
        let directory = tempfile::Builder::new()
            .prefix("atomos-settingsd-")
            .tempdir()
            .expect("a directory of the test's own");
        let backlights = directory.path().join("backlights");
        std::fs::create_dir_all(&backlights).expect("the backlights' directory");
        for (name, kind, max, level) in &setup.backlights {
            super::backlight(&backlights, name, kind, *max, *level);
        }
        setup.said.backlights.clone_from(&backlights);
        let system = bus::logind_and_systemd_s_bus();
        let session = bus::the_person_s_session_bus();
        let said = setup.said.clone();
        let logind = logind::start(&system, setup.said);
        let notifications = setup.notifications.then(|| notification_server(&session));
        let power_place = directory.path().join("power");
        let power = setup.power.then(|| Power::start(&power_place));
        let (compositor, stream) = Compositor::start(setup.offered);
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
            uid: UID,
        };
        let journal = Journal::default();
        let told = Arc::new(Mutex::new(Vec::new()));
        let daemon = {
            let mut journal = journal.clone();
            let mut watching = Watching {
                told: Arc::clone(&told),
                watchdog: setup.watchdog,
            };
            // Each round of the daemon's loop said as a change a test may
            // wait for, and its end too.
            std::thread::spawn(move || {
                let ended = Daemon::start(places, PACE, &mut journal).and_then(|mut daemon| {
                    loop {
                        daemon.serve_once(&mut journal, &mut watching)?;
                        super::changed();
                    }
                });
                super::changed();
                ended
            })
        };
        Self {
            journal,
            said,
            logind,
            notifications,
            power,
            compositor,
            client,
            directory,
            daemon: Some(daemon),
            system,
            session,
            told,
        }
    }

    /// The machine laid out as `setup` says, its daemon serving.
    pub(crate) fn serving(setup: Setup) -> Self {
        let machine = Self::start(setup);
        machine
            .journal
            .awaited("serving de.ts13.atomos.SettingsDaemon");
        machine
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
        let mut held = self.said.inhibitors.lock().expect("the inhibitors");
        *held = inhibitors
            .iter()
            .map(|(what, uid)| ((*what).to_owned(), *uid))
            .collect();
        let words: Vec<&str> = inhibitors.iter().map(|(what, _)| *what).collect();
        drop(held);
        self.logind.emit(logind::manager_changed(
            "BlockInhibited",
            words.join(":").into(),
        ));
    }

    /// The panel's level set to `level` by another than the daemon -- keys
    /// the firmware handles --, written whole at once as the kernel's
    /// attribute is.
    pub(crate) fn moved(&self, name: &str, level: u32) {
        let place = self.directory.path().join("backlights").join(name);
        std::fs::write(place.join("brightness.new"), format!("{level}\n")).expect("the level");
        std::fs::rename(place.join("brightness.new"), place.join("brightness")).expect("the level");
    }

    /// The panel's level, as its file says it.
    pub(crate) fn level(&self, name: &str) -> u32 {
        let text = std::fs::read_to_string(
            self.directory
                .path()
                .join("backlights")
                .join(name)
                .join("brightness"),
        )
        .expect("the level");
        text.trim().parse().expect("a number")
    }

    /// The daemon's `member` called with `body` by the client.
    pub(crate) fn call(
        &mut self,
        interface: &str,
        member: &str,
        body: Vec<Value>,
    ) -> Result<Message, connection::Error> {
        let call = Message::method_call(PATH, member)
            .and_then(|call| call.with_interface(interface))
            .and_then(|call| call.with_destination(NAME))
            .and_then(|call| call.with_body(body))
            .expect("a call");
        self.client.call(&call, Timeout::Answer.duration())
    }

    /// The daemon's property `name`, as the client reads it.
    pub(crate) fn property(&mut self, name: &str) -> Value {
        self.client
            .property(NAME, PATH, INTERFACE, name, Timeout::Answer.duration())
            .expect("the property")
    }

    /// Waits until the daemon's property `name` is `wanted`, within
    /// [`Timeout::Answer`]: the daemon's `PropertiesChanged`, which
    /// announces every change with its new value, listened to on the
    /// client's connection, and the property read once besides, for a
    /// change before the listening began. A signal the daemon sent before
    /// its answer to that read is older than the value read and is passed
    /// over: one connection numbers what it sends in the order it sends it
    /// (D-Bus Specification, "Message Format": the serial), and the bus
    /// hands each message on with its sender's serial. What else comes to
    /// the client meanwhile is passed over.
    pub(crate) fn announced(&mut self, name: &str, wanted: &Value) {
        let within = Timeout::Answer.duration();
        let deadline = Instant::now() + within;
        let rule = MatchRule::new()
            .kind(Kind::Signal)
            .sender(NAME)
            .and_then(|rule| rule.path(PATH))
            .and_then(|rule| rule.member("PropertiesChanged"))
            .expect("a rule");
        self.client.add_match(&rule, within).expect("listened");
        let answer = self
            .call(
                connection::PROPERTIES,
                "Get",
                vec![INTERFACE.into(), name.into()],
            )
            .expect("the property");
        let answered = answer.serial().expect("a numbered answer");
        let mut now = answer
            .body()
            .expect("a body")
            .first()
            .and_then(Value::variant)
            .cloned()
            .expect("the property");
        while now != *wanted {
            assert!(
                Instant::now() < deadline,
                "the daemon's {name} never became {wanted:?}: {now:?}"
            );
            let Some(message) = self
                .client
                .receive(deadline.saturating_duration_since(Instant::now()))
                .expect("received")
            else {
                panic!("the daemon's {name} never became {wanted:?}: {now:?}");
            };
            let changed = (message.kind() == Kind::Signal
                && message.serial().is_some_and(|serial| serial > answered))
            .then(|| message.body().ok())
            .flatten()
            .and_then(|body| body.get(1).and_then(Value::array))
            .and_then(|changed| changed.entry(name).and_then(Value::variant).cloned());
            if let Some(changed) = changed {
                now = changed;
            }
        }
        self.client
            .remove_match(&rule, within)
            .expect("no longer listened");
    }

    /// The bodies of the notification server's calls of `member`.
    pub(crate) fn notified(&self, member: &str) -> Vec<Vec<Value>> {
        self.notifications
            .as_ref()
            .map_or_default(|server| server.calls(member))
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
fn notification_server(bus: &Bus) -> Peer {
    let next = Arc::new(AtomicU32::new(1));
    Peer::start(
        bus,
        &["org.freedesktop.Notifications"],
        Box::new(
            move |call: &Message| match call.member().map(ToString::to_string).as_deref() {
                Some("Notify") => Reply::Values(vec![next.fetch_add(1, Ordering::Relaxed).into()]),
                _ => Reply::Values(Vec::new()),
            },
        ),
    )
}
