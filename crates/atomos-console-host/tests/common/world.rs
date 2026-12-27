// SPDX-License-Identifier: GPL-3.0-or-later

//! A bus of the test's own with a service manager and the service on it,
//! and a client: the test itself, whose process the kernel's files the
//! world writes place in the unit the test chooses -- the Console's, as
//! the image installs it, where it chooses none other.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::mpsc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use atomos_console_host::inspect::Kernel;
use atomos_console_host::service::{self, Settings};
use atomos_console_model::interface;
use atomos_dbus::connection::{self, Connection};
use atomos_dbus::matching::MatchRule;
use atomos_dbus::message::{Argument, Kind, Message};
use atomos_dbus::signature::Type;
use atomos_dbus::value::{Array, Value};
use atomos_testkit::bus::Bus;
use atomos_testkit::timeout::Timeout;

use super::systemd::{State, Systemd, Unit, owner_until};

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
    /// The user the service serves: the test's own, or another.
    pub(crate) person: u32,
}

impl Default for Making {
    fn default() -> Self {
        Self {
            caller: Some((CONSOLE.to_owned(), console())),
            state: State::default(),
            idle: Timeout::Start.duration(),
            person: uid(),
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
        let systemd = Systemd::start(bus.address(), making.state);
        let settings = Settings {
            shell: PathBuf::from("/bin/sh"),
            kernel: Kernel {
                groups: kernel.path().join("cgroup"),
                processes: kernel.path().join("proc"),
            },
            uid: making.person,
            idle: making.idle,
        };
        let address = bus.address().to_owned();
        let mut client = Connection::open(bus.address(), PATIENCE).expect("the client");
        let service = std::thread::spawn(move || {
            let mut connection = Connection::open(&address, PATIENCE)?;
            service::run(&mut connection, &settings)
        });
        // Served once the name has an owner, as the bus says.
        assert!(
            owner_until(&mut client, interface::NAME.word(), true, PATIENCE),
            "the service did not take its name"
        );
        Self {
            systemd,
            service: Some(service),
            client,
            kernel,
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
            .interface(interface::INTERFACE)
            .and_then(|rule| rule.member(interface::EXITED_SIGNAL))
            .expect("a rule");
        self.client.add_match(&rule, PATIENCE).expect("listened");
    }

    /// The next shell's end the service says, as it says it: the unit, the
    /// code and the status; within `within`, or none. Within nothing, the
    /// ends already with the client alone are read.
    pub(crate) fn exited(&mut self, within: Duration) -> Option<(String, i32, i32)> {
        let deadline = Instant::now() + within;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            let message = self.client.receive(left).expect("received")?;
            if let Some(end) = end_of(&message) {
                return Some(end);
            }
        }
    }

    /// Every shell's end the service says until it lets go of its name, as
    /// it does as it ends, within `within`: `None` where it still holds the
    /// name then. None it said is missed: it says each end before it ends,
    /// and the bus sends the client what the service sent ahead of the
    /// bus's own word that the name is free -- its `NameOwnerChanged`, or
    /// its answer that the name has no owner.
    pub(crate) fn ends_until_let_go(
        &mut self,
        within: Duration,
    ) -> Option<Vec<(String, i32, i32)>> {
        let started = Instant::now();
        let rule = MatchRule::new()
            .kind(Kind::Signal)
            .sender(connection::BUS)
            .and_then(|rule| rule.member("NameOwnerChanged"))
            .and_then(|rule| rule.argument(0, interface::NAME.word()))
            .expect("a rule");
        self.client.add_match(&rule, within).expect("listened");
        let mut owned = self
            .client
            .name_owner(interface::NAME.word(), within)
            .expect("asked")
            .is_some();
        let mut said = Vec::new();
        loop {
            // Once the name is free, only what is with the client already.
            let left = if owned {
                within.saturating_sub(started.elapsed())
            } else {
                Duration::ZERO
            };
            let Some(message) = self.client.receive(left).expect("received") else {
                break;
            };
            if let Some(end) = end_of(&message) {
                said.push(end);
            } else if message.kind() == Kind::Signal
                && message
                    .member()
                    .is_some_and(|member| *member == "NameOwnerChanged")
                && message.argument(0) == Some(Argument::Text(interface::NAME.word()))
            {
                owned = message.argument(2) != Some(Argument::Text(""));
            }
        }
        self.client
            .remove_match(&rule, within)
            .expect("no longer listened");
        (!owned).then_some(said)
    }

    /// The units the manager is asked about by `GetUnit` from now on, each
    /// name as it is asked: the service asks of a shell's unit when its
    /// idle time is up and a shell runs, and when it inspects one.
    pub(crate) fn units_asked(&self) -> mpsc::Receiver<String> {
        let (sender, asked) = mpsc::channel();
        self.systemd.state.lock().expect("the state").units_asked = Some(sender);
        asked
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

    /// Ends the bus and waits for the service, which ends with it.
    pub(crate) fn end(mut self) -> Result<(), service::Error> {
        self.bus.stop();
        self.service
            .take()
            .expect("the service")
            .join()
            .expect("the service's thread")
    }
}

/// The shell's end `message` says, where it is the service's `Exited`:
/// the unit, the code and the status.
fn end_of(message: &Message) -> Option<(String, i32, i32)> {
    if message
        .member()
        .is_none_or(|member| *member != interface::EXITED_SIGNAL)
    {
        return None;
    }
    let body = message.body().expect("a body");
    let [unit, code, status] = body else {
        panic!("Exited(sii), not {body:?}");
    };
    Some((
        unit.string().expect("s").to_owned(),
        code.int32().expect("i"),
        status.int32().expect("i"),
    ))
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
