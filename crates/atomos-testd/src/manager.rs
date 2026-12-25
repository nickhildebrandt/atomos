// SPDX-License-Identifier: Apache-2.0

//! systemd's manager as the daemon waits on it, on the system bus: told
//! every change of a unit's properties from the moment it subscribed, so
//! that a wait for a unit's state is woken by the change -- never by a look
//! again after a pause. The manager sends a unit's `PropertiesChanged` only
//! while a client is subscribed (`Subscribe`, org.freedesktop.systemd1(5)),
//! and the bus routes it only to a client whose rule matches it; so the
//! rule is added and the subscription made before anything is looked at,
//! and a change between a look and the wait is told to the wait.
//!
//! Over the system bus, never PID 1's private socket: systemd 257's own
//! server leaves a call that came in one read with the authentication
//! unread until more arrives ([`crate::systemd`]), which the bus's broker
//! does not. A claim whose breaker stops the bus asks nothing here.

use std::time::{Duration, Instant};

use atomos_dbus::connection::Connection;
use atomos_dbus::matching::MatchRule;
use atomos_dbus::message::{Kind, Message};
use atomos_dbus::value::Value;

use crate::answer::failed;

/// The manager's name on the bus.
pub(crate) const SYSTEMD: &str = "org.freedesktop.systemd1";

/// The manager's own object.
const MANAGER_PATH: &str = "/org/freedesktop/systemd1";

/// The manager's interface.
const MANAGER: &str = "org.freedesktop.systemd1.Manager";

/// A unit's interface, whose `ActiveState` is asked.
pub(crate) const UNIT: &str = "org.freedesktop.systemd1.Unit";

/// The properties' interface, whose `PropertiesChanged` tells a change.
pub(crate) const PROPERTIES: &str = "org.freedesktop.DBus.Properties";

/// How long the bus and the manager are given to answer one call.
const PATIENCE: Duration = Duration::from_secs(10);

/// A connection to the system bus subscribed to the manager's changes of
/// its units.
pub(crate) struct Manager {
    connection: Connection,
    /// The manager's unique name, which its signals carry as their sender.
    manager: String,
}

impl Manager {
    /// Connected to the bus at `address`, and told every change of a
    /// unit's properties from now on.
    ///
    /// # Errors
    ///
    /// Why the bus or the manager could not be asked.
    pub(crate) fn subscribed(address: &str) -> Result<Self, String> {
        let on = |what: &str| format!("the service manager on {address}: {what}");
        let mut connection =
            Connection::open(address, PATIENCE).map_err(failed(on("not connected")))?;
        let rule = MatchRule::new()
            .kind(Kind::Signal)
            .sender(SYSTEMD)
            .and_then(|rule| rule.interface(PROPERTIES))
            .and_then(|rule| rule.member("PropertiesChanged"))
            .and_then(|rule| rule.argument(0, UNIT))
            .map_err(failed(on("no rule")))?;
        connection
            .add_match(&rule, PATIENCE)
            .map_err(failed(on("its changes not asked for")))?;
        let subscribe = Message::method_call(MANAGER_PATH, "Subscribe")
            .and_then(|call| call.with_interface(MANAGER))
            .and_then(|call| call.with_destination(SYSTEMD))
            .map_err(failed(on("no call")))?;
        let answer = connection
            .call(&subscribe, PATIENCE)
            .map_err(failed(on("not subscribed")))?;
        // The sender of the answer that grants the subscription is the
        // manager that holds it: its signals are told by that name.
        let manager = answer
            .sender()
            .map(ToString::to_string)
            .ok_or(on("answered unnamed"))?;
        Ok(Self {
            connection,
            manager,
        })
    }

    /// The object of the unit `name`, loaded where it is not (`LoadUnit`).
    ///
    /// # Errors
    ///
    /// Why the manager did not say it.
    pub(crate) fn unit(&mut self, name: &str) -> Result<String, String> {
        let load = Message::method_call(MANAGER_PATH, "LoadUnit")
            .and_then(|call| call.with_interface(MANAGER))
            .and_then(|call| call.with_destination(SYSTEMD))
            .and_then(|call| call.with_body(vec![name.into()]))
            .map_err(failed(format_args!("{name}: no call")))?;
        let answer = self
            .connection
            .call(&load, PATIENCE)
            .map_err(failed(format_args!("{name} was not loaded")))?;
        let body = answer.body().map_err(failed(name))?;
        body.first()
            .and_then(Value::string_or_path)
            .map(str::to_owned)
            .ok_or(format!("the service manager named no object of {name}"))
    }

    /// The `ActiveState` of the unit at `object`: `active`, `activating`
    /// and the like.
    ///
    /// # Errors
    ///
    /// Why the manager did not say it.
    pub(crate) fn active_state(&mut self, object: &str) -> Result<String, String> {
        let state = self
            .connection
            .property(SYSTEMD, object, UNIT, "ActiveState", PATIENCE)
            .map_err(failed(format_args!("{object}'s ActiveState")))?;
        state
            .string()
            .map(str::to_owned)
            .ok_or(format!("{object}'s ActiveState is no text"))
    }

    /// Waited for until the manager tells a change of the unit at `object`
    /// -- of any unit, for none -- by `deadline`: whether it did. What else
    /// comes meanwhile is passed over; messages the connection let go, too
    /// many having come, are taken as a change, as one may have been among
    /// them.
    ///
    /// # Errors
    ///
    /// Why the bus could not be read.
    pub(crate) fn changed(
        &mut self,
        object: Option<&str>,
        deadline: Instant,
    ) -> Result<bool, String> {
        loop {
            if self.connection.let_go() > 0 {
                return Ok(true);
            }
            let left = deadline.saturating_duration_since(Instant::now());
            let Some(message) = self
                .connection
                .receive(left)
                .map_err(failed("the service manager's changes"))?
            else {
                return Ok(false);
            };
            if self.tells_a_change(&message, object) {
                return Ok(true);
            }
        }
    }

    /// Whether `message` is the manager's `PropertiesChanged` of a unit's
    /// interface, of the unit at `object` where one is named.
    fn tells_a_change(&self, message: &Message, object: Option<&str>) -> bool {
        message.kind() == Kind::Signal
            && message
                .sender()
                .is_some_and(|sender| *sender == *self.manager)
            && message
                .interface()
                .is_some_and(|interface| *interface == PROPERTIES)
            && message
                .member()
                .is_some_and(|member| *member == "PropertiesChanged")
            && object.is_none_or(|object| message.path().is_some_and(|path| *path == *object))
            && message
                .body()
                .is_ok_and(|body| body.first().and_then(Value::string) == Some(UNIT))
    }
}

/// `unit` waited for until it is active, by `deadline`, on the manager at
/// `address`: subscribed first, its state looked at once, and again at
/// each change the manager tells of it.
///
/// # Errors
///
/// Its last state, where it was not active by then; or why the manager
/// could not be asked.
pub(crate) fn active_by(address: &str, unit: &str, deadline: Instant) -> Result<(), String> {
    let mut manager = Manager::subscribed(address)?;
    let object = manager.unit(unit)?;
    loop {
        let state = manager.active_state(&object)?;
        if state == "active" {
            return Ok(());
        }
        if !manager.changed(Some(&object), deadline)? {
            return Err(format!("ActiveState={state}"));
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::collections::VecDeque;
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    use atomos_dbus::connection::QUEUED_BYTES;
    use atomos_dbus::message::{Kind, Message};
    use atomos_dbus::signature::Type;
    use atomos_dbus::value::{Array, Value};
    use atomos_namespace::{ReverseDomainName, Standard};
    use atomos_testkit::bus::{Bus, Configuration};
    use atomos_testkit::timeout::Timeout;

    use super::{Manager, PROPERTIES, SYSTEMD, UNIT, active_by};

    /// The object a stand-in names every unit by.
    const OBJECT: &str = "/org/freedesktop/systemd1/unit/graphical_2etarget";

    /// Another unit's object.
    const OTHER: &str = "/org/freedesktop/systemd1/unit/multi_2duser_2etarget";

    /// A service manager of a test's own, on a system bus of the test's own:
    /// it holds systemd's name and answers `Subscribe`, `LoadUnit` and a
    /// unit's `ActiveState` -- the first of its states, which it leaves for
    /// the next, announced by `PropertiesChanged` of the unit, as soon as
    /// it has answered one that is not the last. It answers until its bus
    /// is dropped, which closes its connection.
    pub(crate) struct Standing {
        bus: Bus,
        /// The calls it was asked, by their members.
        pub(crate) asked: Arc<Mutex<Vec<String>>>,
    }

    impl Standing {
        /// Answering, its unit in `states` one after another.
        pub(crate) fn start(states: &[&str]) -> Self {
            Self::begun(states, false)
        }

        /// Answering, its unit in `states` one after another -- but
        /// leaving the first for the next unannounced, as it floods the
        /// waiting client, before its first answer to a `Get`, with more of
        /// another unit's changes than its connection keeps
        /// ([`atomos_dbus::connection::QUEUED_BYTES`]).
        fn flooding(states: &[&str]) -> Self {
            Self::begun(states, true)
        }

        /// Answering, flooding first where `flood` says so.
        fn begun(states: &[&str], mut flood: bool) -> Self {
            let configuration = Configuration::system().owning(SYSTEMD);
            // A flood the bus delivers whole: twice what the client keeps,
            // which a lone sender may fill half of (decision 0240).
            let configuration = if flood {
                configuration.outbox_budget(4 * QUEUED_BYTES)
            } else {
                configuration
            };
            let bus = Bus::configured("manager", configuration);
            let mut connection = bus.connect();
            assert_eq!(
                connection
                    .request_name(
                        const { ReverseDomainName::standard(Standard::FreeDesktop, SYSTEMD) },
                        4,
                        Timeout::Answer.duration(),
                    )
                    .expect("the name"),
                1
            );
            let asked = Arc::new(Mutex::new(Vec::new()));
            let mut states: VecDeque<String> =
                states.iter().map(|state| (*state).to_owned()).collect();
            std::thread::spawn({
                let asked = Arc::clone(&asked);
                move || {
                    while let Ok(Some(call)) = connection.receive(Timeout::Scenario.duration()) {
                        if call.kind() != Kind::MethodCall {
                            continue;
                        }
                        let member = call.member().map_or_else(String::new, ToString::to_string);
                        asked.lock().expect("the calls").push(member.clone());
                        let body: Vec<Value> = match member.as_str() {
                            "LoadUnit" => vec![OBJECT.into()],
                            "Get" => vec![Value::Variant(Box::new(
                                states.front().map_or("inactive", String::as_str).into(),
                            ))],
                            _ => Vec::new(),
                        };
                        let flooded = flood && member == "Get";
                        if flooded {
                            flood = false;
                            let page = "x".repeat(1 << 20);
                            for _ in 0..=(QUEUED_BYTES >> 20) + 1 {
                                connection
                                    .send(&changed_with(OTHER, &page), Timeout::Answer.duration())
                                    .expect("flooded");
                            }
                        }
                        let answer = Message::method_return(&call)
                            .and_then(|answer| answer.with_body(body))
                            .expect("an answer");
                        connection
                            .send(&answer, Timeout::Answer.duration())
                            .expect("answered");
                        if member == "Get" && states.len() > 1 {
                            states.pop_front();
                            if !flooded {
                                connection
                                    .send(&changed(OBJECT), Timeout::Answer.duration())
                                    .expect("announced");
                            }
                        }
                    }
                }
            });
            Self { bus, asked }
        }

        /// Its bus's address.
        pub(crate) fn address(&self) -> &str {
            self.bus.address()
        }
    }

    /// The manager's `PropertiesChanged` of the unit at `object`.
    pub(crate) fn changed(object: &str) -> Message {
        signalled(object, Vec::new())
    }

    /// The manager's `PropertiesChanged` of the unit at `object`, which says
    /// `invalidated` a property no longer known.
    fn changed_with(object: &str, invalidated: &str) -> Message {
        signalled(object, vec![invalidated.into()])
    }

    /// A `PropertiesChanged` of the unit at `object`, with no value and
    /// the properties `invalidated`.
    fn signalled(object: &str, invalidated: Vec<Value>) -> Message {
        let invalidated = Array::new(Type::String, invalidated).expect("an array");
        Message::signal(object, PROPERTIES, "PropertiesChanged")
            .and_then(|signal| {
                signal.with_body(vec![
                    UNIT.into(),
                    Value::Array(Array::variant_dictionary(Vec::new())),
                    Value::Array(invalidated),
                ])
            })
            .expect("a signal")
    }

    /// State transition, oracle org.freedesktop.systemd1(5): a unit
    /// activating is waited for until the manager tells its change, then
    /// looked at again and found active, long before the bound -- the
    /// subscription made before the first look.
    #[test]
    fn a_unit_is_waited_for_until_the_manager_tells_it_is_active() {
        let manager = Standing::start(&["activating", "activating", "active"]);
        let bound = Timeout::Answer.duration();
        let began = Instant::now();
        assert_eq!(
            active_by(manager.address(), "graphical.target", began + bound),
            Ok(())
        );
        assert!(began.elapsed() < bound, "woken by the changes");
        assert_eq!(
            *manager.asked.lock().expect("the calls"),
            ["Subscribe", "LoadUnit", "Get", "Get", "Get"]
        );
    }

    /// Boundary of what is kept: changes let go while a call waited, more
    /// having come than the connection keeps, are taken as a change of the
    /// unit waited for -- one may have been among them -- and its state
    /// looked at again, though the kept ones are all another unit's and
    /// none of its own was announced.
    #[test]
    fn changes_let_go_for_too_many_wake_the_wait_as_a_change_would() {
        let manager = Standing::flooding(&["activating", "active"]);
        let bound = Timeout::Answer.duration();
        let began = Instant::now();
        assert_eq!(
            active_by(manager.address(), "graphical.target", began + bound),
            Ok(())
        );
        assert!(began.elapsed() < bound, "woken by the loss");
        assert_eq!(
            *manager.asked.lock().expect("the calls"),
            ["Subscribe", "LoadUnit", "Get", "Get"]
        );
    }

    /// Boundary of the wait: a unit that stays as it is is said by its
    /// state at the deadline; a bus nobody serves is said so at once.
    #[test]
    fn a_unit_never_active_is_said_by_its_state_at_the_deadline() {
        let manager = Standing::start(&["activating"]);
        let short = Duration::from_millis(50);
        let began = Instant::now();
        assert_eq!(
            active_by(manager.address(), "graphical.target", began + short),
            Err("ActiveState=activating".to_owned())
        );
        assert!(began.elapsed() >= short, "{:?}", began.elapsed());
        let why = active_by(
            "unix:path=/nonexistent/bus",
            "graphical.target",
            Instant::now(),
        )
        .expect_err("no bus");
        assert!(
            why.starts_with("the service manager on unix:path=/nonexistent/bus: not connected: "),
            "{why}"
        );
    }

    /// Equivalence partitioning of what comes: the manager's change of
    /// the unit waited for, or of any unit where none is named, wakes the
    /// wait; another unit's, another sender's, another interface's change
    /// and another signal do not.
    #[test]
    fn only_the_manager_s_change_of_the_unit_waited_for_wakes_the_wait() {
        let manager = Standing::start(&["active"]);
        let waiting = Manager::subscribed(manager.address()).expect("subscribed");
        let from = |sender: &str, message: Message| message.with_sender(sender).expect("sent by");
        let ours = waiting.manager.clone();
        assert!(waiting.tells_a_change(&from(&ours, changed(OBJECT)), Some(OBJECT)));
        assert!(waiting.tells_a_change(&from(&ours, changed(OTHER)), None));
        assert!(!waiting.tells_a_change(&from(&ours, changed(OTHER)), Some(OBJECT)));
        assert!(!waiting.tells_a_change(&from(":1.999", changed(OBJECT)), Some(OBJECT)));
        let service = Message::signal(OBJECT, PROPERTIES, "PropertiesChanged")
            .and_then(|signal| {
                signal.with_body(vec![
                    "org.freedesktop.systemd1.Service".into(),
                    Value::Array(Array::variant_dictionary(Vec::new())),
                    Value::Array(Array::new(Type::String, Vec::new()).expect("an array")),
                ])
            })
            .expect("a signal");
        assert!(!waiting.tells_a_change(&from(&ours, service), Some(OBJECT)));
        let removed = Message::signal(
            "/org/freedesktop/systemd1",
            "org.freedesktop.systemd1.Manager",
            "UnitRemoved",
        )
        .expect("a signal");
        assert!(!waiting.tells_a_change(&from(&ours, removed), None));
    }
}
