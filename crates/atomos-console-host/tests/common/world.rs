// SPDX-License-Identifier: GPL-3.0-or-later

//! A bus of the test's own with a service manager and the service on it,
//! and a client: the test itself, whose process the kernel's files the
//! world writes place in the unit the test chooses -- the Console's, as
//! the image installs it, where it chooses none other. Beside it a system
//! bus of the test's own with the system's manager on it
//! (atomos-testkit's [`SystemManager`]), which names the test's process --
//! the service manager's, on a thread of the test -- the person's manager.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::mpsc;
use std::thread::JoinHandle;
use std::time::Duration;

use atomos_console_host::inspect::Kernel;
use atomos_console_host::service::{self, Settings};
use atomos_console_host::shell;
use atomos_console_model::interface;
use atomos_dbus::connection::{self, Connection};
use atomos_dbus::matching::MatchRule;
use atomos_dbus::message::{Kind, Message};
use atomos_dbus::signature::Type;
use atomos_dbus::specified;
use atomos_dbus::value::{Array, Value};
use atomos_journal::message::Message as Catalogued;
use atomos_journal::{Recorded, Recording, Sending};
use atomos_testkit::bus::Bus;
use atomos_testkit::timeout::Timeout;
use atomos_testkit::user_manager::SystemManager;

use super::systemd::{SYSTEMD, State, Systemd, Unit, owner_until, serving};

/// How long an answer is waited for.
pub(crate) const PATIENCE: Duration = Timeout::Answer.duration();

/// The Console's app unit.
pub(crate) const CONSOLE: &str = "app-de.ts13.atomos.Console.service";

/// The Console's app unit as the image installs it.
pub(crate) fn console() -> Unit {
    Unit {
        fragment: "/usr/lib/systemd/user/app-de.ts13.atomos.Console.service".to_owned(),
        ..Unit::default()
    }
}

/// The test's user.
pub(crate) fn uid() -> u32 {
    atomos_syscall::process::getuid().as_raw()
}

/// The control group of `unit`, an app's, of the person's manager.
pub(crate) fn in_the_manager(unit: &str) -> String {
    let uid = uid();
    format!("/user.slice/user-{uid}.slice/user@{uid}.service/app.slice/{unit}")
}

/// What the service said, kept for a test to read by the messages'
/// identities (decision 0256): heard as the service's thread says it, and
/// kept, so that each read is everything said so far.
pub(crate) struct Said {
    /// The service's journal, as the test hears it.
    heard: mpsc::Receiver<Recorded>,
    /// What was heard so far.
    kept: RefCell<Recording>,
}

impl Said {
    /// The journal the service says its entries to, and what it said.
    fn journal() -> (Sending, Self) {
        let (sender, heard) = mpsc::channel();
        let said = Self {
            heard,
            kept: RefCell::default(),
        };
        (Sending(sender), said)
    }

    /// The texts of the entries of `message` said so far, in order.
    pub(crate) fn of(&self, message: &Catalogued) -> Vec<String> {
        let mut kept = self.kept.borrow_mut();
        kept.entries.extend(self.heard.try_iter());
        kept.of(message)
            .into_iter()
            .map(|entry| entry.text.clone())
            .collect()
    }

    /// The value of the field `field` of each entry of `message` said so
    /// far, in order: none for an entry without it.
    pub(crate) fn field_of(&self, message: &Catalogued, field: &str) -> Vec<Option<String>> {
        let mut kept = self.kept.borrow_mut();
        kept.entries.extend(self.heard.try_iter());
        kept.of(message)
            .into_iter()
            .map(|entry| {
                entry
                    .fields
                    .iter()
                    .find(|(name, _)| name == field)
                    .map(|(_, value)| value.clone())
            })
            .collect()
    }
}

/// A world: the bus, the manager, the service and the client.
pub(crate) struct World {
    /// The service manager.
    pub(crate) systemd: Systemd,
    /// The service's thread, and what it returned.
    pub(crate) service: Option<JoinHandle<Result<(), service::Error>>>,
    /// The test's connection.
    pub(crate) client: Connection,
    /// Where the service reads the kernel's files.
    pub(crate) kernel: tempfile::TempDir,
    /// What the service said.
    pub(crate) said: Said,
    /// The system's manager, on its system bus.
    pub(crate) system: SystemManager,
    /// The bus, last to go.
    pub(crate) bus: Bus,
}

/// How the world is made.
pub(crate) struct Making {
    /// The unit the kernel's files place the test's process in, by its
    /// name, as the manager has it: none where they place it in no unit of
    /// the person's manager.
    pub(crate) caller: Option<(String, Unit)>,
    /// The manager's behaviour.
    pub(crate) state: State,
    /// The service's idle time.
    pub(crate) idle: Duration,
}

impl Default for Making {
    fn default() -> Self {
        Self {
            caller: Some((CONSOLE.to_owned(), console())),
            state: State::default(),
            idle: Timeout::Start.duration(),
        }
    }
}

impl World {
    /// The world `making` says.
    pub(crate) fn new(name: &str, mut making: Making) -> Self {
        let bus = Bus::start(name);
        let kernel = tempfile::TempDir::new().expect("a directory");
        // The test's process, in the unit chosen of the person's manager,
        // or in a session's scope, outside it.
        let group = match making.caller {
            Some((name, mut unit)) => {
                // Where the manager runs it is where the kernel's files
                // place the caller.
                let group = in_the_manager(&name);
                unit.group.clone_from(&group);
                making.state.units.insert(name.clone(), unit);
                making.state.caller = Some(name);
                group
            }
            None => format!("/user.slice/user-{}.slice/session-2.scope", uid()),
        };
        atomos_testkit::peers::placed(&kernel.path().join("proc"), std::process::id(), &group);
        let (listing, listed) = mpsc::channel();
        making.state.listing = Some(listing);
        let systemd = Systemd::start(bus.address(), making.state);
        let system = SystemManager::played(name);
        let settings = Settings {
            shell: PathBuf::from("/bin/sh"),
            kernel: Kernel {
                groups: kernel.path().join("cgroup"),
                processes: kernel.path().join("proc"),
            },
            idle: making.idle,
        };
        let addresses = (bus.address().to_owned(), system.address().to_owned());
        let mut client = Connection::open(bus.address(), PATIENCE).expect("the client");
        let (mut journal, said) = Said::journal();
        let service = std::thread::spawn(move || {
            service::served((&addresses.0, &addresses.1), &settings, &mut journal)
        });
        // Served once the name has an owner, as the bus says, and the
        // manager listed its shells to the service, the last call of its
        // start: the manager anchored and subscribed to by then. A `Ping`
        // is no sign of it, as the connection answers Peer's calls itself,
        // at once, whatever the service is doing.
        assert!(
            owner_until(&mut client, interface::NAME.word(), true, PATIENCE),
            "the service did not take its name"
        );
        listed
            .recv_timeout(PATIENCE)
            .expect("the service asked the manager for its shells");
        Self {
            systemd,
            service: Some(service),
            client,
            kernel,
            said,
            system,
            bus,
        }
    }

    /// The service's answer to `member` with `body`.
    pub(crate) fn call(
        &mut self,
        member: &str,
        body: Vec<Value>,
    ) -> Result<Message, connection::Error> {
        let call = Message::method_call(interface::PATH, member)
            .and_then(|call| call.with_interface(interface::INTERFACE))
            .and_then(|call| call.with_destination(interface::NAME.word()))
            .and_then(|call| call.with_body(body))
            .expect("a call");
        self.client.call(&call, PATIENCE)
    }

    /// The service's answer to `Open` with `options`.
    pub(crate) fn open(
        &mut self,
        options: Vec<(&str, Value)>,
    ) -> Result<Message, connection::Error> {
        self.call(interface::OPEN, vec![dictionary(options)])
    }

    /// Has the client hear the service's word of a shell's end.
    pub(crate) fn listen_for_ends(&mut self) {
        let rule = MatchRule::new()
            .kind(Kind::Signal)
            .interface(interface::INTERFACE.word())
            .and_then(|rule| rule.member(interface::EXITED_SIGNAL))
            .expect("a rule");
        self.client.add_match(&rule, PATIENCE).expect("listened");
    }

    /// The next shell's end the service says, as it says it: the unit, the
    /// code and the status; within `within`, or none.
    pub(crate) fn exited(&mut self, within: Duration) -> Option<(String, i32, i32)> {
        let deadline = std::time::Instant::now() + within;
        loop {
            let left = deadline.saturating_duration_since(std::time::Instant::now());
            let message = self.client.receive(left).expect("received")?;
            if message
                .member()
                .is_some_and(|member| *member == interface::EXITED_SIGNAL)
            {
                let body = message.body().expect("a body");
                let [unit, code, status] = body else {
                    panic!("Exited(sii), not {body:?}");
                };
                return Some((
                    unit.string().expect("s").to_owned(),
                    code.int32().expect("i"),
                    status.int32().expect("i"),
                ));
            }
        }
    }

    /// The properties of the units the manager was asked to start.
    pub(crate) fn started(&self) -> Vec<(String, BTreeMap<String, Value>)> {
        self.systemd
            .state
            .lock()
            .expect("the state")
            .started
            .clone()
    }

    /// Whether the service let go of its name within `within`, as it does
    /// as it ends: the bus says so.
    pub(crate) fn let_go(&mut self, within: Duration) -> bool {
        owner_until(&mut self.client, interface::NAME.word(), false, within)
    }

    /// The manager re-executed, as `systemctl --user daemon-reexec` has
    /// it: its connection closed, and a new one -- of a new unique name --
    /// holding systemd's name, with what it held and was asked; the client
    /// hears the bus say the name was let go before it is taken again.
    pub(crate) fn reexecuted(&mut self) {
        // Ordering: Relaxed -- a stop flag that publishes no data: the thread that polls it only
        // ends, and `join` below synchronises with it.
        self.systemd.stop.store(true, Ordering::Relaxed);
        if let Some(thread) = self.systemd.thread.take() {
            thread.join().expect("the manager's thread");
        }
        assert!(
            owner_until(&mut self.client, SYSTEMD, false, PATIENCE),
            "the manager let go of its name"
        );
        let (stop, thread) = serving(self.bus.address(), &self.systemd.state);
        self.systemd.stop = stop;
        self.systemd.thread = Some(thread);
    }

    /// Once the service's loop took all that came before this: a call only
    /// the loop answers, in order -- an `Inspect` of no shell of its,
    /// answered or refused; not a `Ping`, which the connection answers
    /// itself, at once, whatever the service is doing.
    pub(crate) fn served_so_far(&mut self) {
        match self.call(interface::INSPECT, vec![shell::unit_name([0; 16]).into()]) {
            Ok(_) => {}
            Err(connection::Error::Refused { name, .. })
                if name != specified::NO_REPLY.word()
                    && name != specified::SERVICE_UNKNOWN.word() => {}
            Err(error) => panic!("the service does not serve: {}", atomos_error::said(&error)),
        }
    }

    /// The manager gone from the bus, nobody holding systemd's name after
    /// it: its connection closed, and the client hearing the bus say so.
    pub(crate) fn unheld(&mut self) {
        // Ordering: Relaxed -- a stop flag that publishes no data: the thread that polls it only
        // ends, and `join` below synchronises with it.
        self.systemd.stop.store(true, Ordering::Relaxed);
        if let Some(thread) = self.systemd.thread.take() {
            thread.join().expect("the manager's thread");
        }
        assert!(
            owner_until(&mut self.client, SYSTEMD, false, PATIENCE),
            "the manager let go of its name"
        );
    }

    /// Ends the bus and waits for the service, which ends with it.
    pub(crate) fn end(self) -> Result<(), service::Error> {
        self.ended().0
    }

    /// As [`World::end`]: how the service ended, and what it said, all of
    /// it, once it is done.
    pub(crate) fn ended(mut self) -> (Result<(), service::Error>, Said) {
        self.bus.stop();
        let ended = self
            .service
            .take()
            .expect("the service")
            .join()
            .expect("the service's thread");
        (ended, self.said)
    }
}

/// `options` as an `a{sv}`.
pub(crate) fn dictionary(options: Vec<(&str, Value)>) -> Value {
    Value::Array(
        Array::dictionary(
            Type::String,
            Type::Variant,
            options
                .into_iter()
                .map(|(key, value)| (key.into(), Value::Variant(Box::new(value))))
                .collect(),
        )
        .expect("a{sv}"),
    )
}

/// `strings` as an `as`.
pub(crate) fn strings(strings: &[&str]) -> Value {
    Value::Array(
        Array::new(
            Type::String,
            strings.iter().map(|string| (*string).into()).collect(),
        )
        .expect("as"),
    )
}
