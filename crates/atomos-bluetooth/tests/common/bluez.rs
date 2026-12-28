// SPDX-License-Identifier: Apache-2.0

//! A BlueZ of the test's own: a connection that holds `org.bluez` on the
//! test's bus and answers as BlueZ 5.82 does -- its object manager, its
//! properties and their signals, an adapter's and a device's methods,
//! the agent manager -- for one adapter and the devices the test gives
//! it. A pairing asks the agent that registered as BlueZ does, the way
//! the test chooses ([`Pairing`]), and the test steers the rest through a
//! control interface of the mock's own, on the bus as well.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::JoinHandle;
use std::time::Duration;

use atomos_dbus::connection::Connection;
use atomos_dbus::matching::MatchRule;
use atomos_dbus::message::{Kind, Message};
use atomos_dbus::specified::{PROPERTIES, UNKNOWN_METHOD};
use atomos_dbus::value::Value;
use atomos_namespace::{ReverseDomainName, Standard};
use atomos_testkit::timeout::Timeout;

use super::bus::{Bus, connected};
use super::values::{interfaces, managed, path, properties, strings};

/// The adapter.
pub(crate) const HCI0: &str = "/org/bluez/hci0";

/// A headset the adapter knows from the start, neither paired nor
/// connected.
pub(crate) const HEADSET: &str = "/org/bluez/hci0/dev_00_1A_7D_DA_71_13";

/// The object the control interface is on, and the interface.
pub(crate) const CONTROL_PATH: &str = "/control";
pub(crate) const CONTROL: &str = CONTROL_INTERFACE.word();

/// [`CONTROL`], the interface the test's calls of the mock are of.
const CONTROL_INTERFACE: ReverseDomainName = atomos_namespace::name!("Test", "Control");

/// BlueZ's agent's interface, which the mock asks.
const AGENT: ReverseDomainName = ReverseDomainName::standard(Standard::BlueZ, "org.bluez.Agent1");

/// The object manager's interface, whose signals say objects came and went.
const OBJECT_MANAGER: ReverseDomainName =
    ReverseDomainName::standard(Standard::FreeDesktop, "org.freedesktop.DBus.ObjectManager");

/// BlueZ's error `name`, `org.bluez.Error.<name>`: a name made as the mock
/// runs, which a test's few refusals leak.
fn bluez_error(name: &str) -> ReverseDomainName {
    let text: &'static str = Box::leak(format!("org.bluez.Error.{name}").into_boxed_str());
    ReverseDomainName::standard(Standard::BlueZ, text)
}

/// The name of a device that never answers a connection.
pub(crate) const FAR_AWAY: &str = "Far away";

/// The name of a device whose connection BlueZ is still trying when the
/// test makes it leave: its `Connect` is not answered.
pub(crate) const TRYING: &str = "Trying";

/// How long anything is waited for.
pub(crate) const PATIENCE: Duration = Timeout::Answer.duration();

/// How a pairing goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Pairing {
    /// The agent is asked to compare these digits.
    Compare(u32),
    /// The agent is asked for the digits the device shows, 123456.
    Enter,
    /// The agent is shown digits to type, and the device types them once
    /// the test says they were (`Typed`), as a device waits for the
    /// person.
    Show(u32),
    /// The agent is asked whether the device, which asked itself, may
    /// pair with nothing compared.
    Allow,
    /// BlueZ answers `Pair` with this error, asking nothing.
    Fail(&'static str),
    /// The agent is asked to compare, and the question is withdrawn
    /// before it answers, as BlueZ does when the device gives up.
    Withdrawn,
}

/// What the mock saw and holds, for the test to read.
#[derive(Debug, Default)]
pub(crate) struct Seen {
    /// Each call of BlueZ's, as `Interface.Member`.
    pub(crate) calls: Vec<String>,
    /// Each property set, as `Interface.Property=value`.
    pub(crate) sets: Vec<String>,
    /// The connection that last asked anything, the client.
    pub(crate) client: Option<String>,
    /// The agent registered, and its capability.
    pub(crate) agent: Option<(String, String, String)>,
    /// What the agent answered an unsolicited question with.
    pub(crate) unsolicited: Vec<String>,
}

/// The mock, running on a thread of its own.
pub(crate) struct Mock {
    thread: Option<JoinHandle<()>>,
    address: String,
    /// Its unique name on the bus.
    pub(crate) unique: String,
    /// What it saw.
    pub(crate) seen: Arc<Mutex<Seen>>,
}

/// The device the mock is to know at `at`, at `address`, named `name`.
pub(crate) fn add(mock: &Mock, at: &str, address: &str, name: &str) {
    mock.control(
        "AddDevice",
        vec![
            Value::ObjectPath(path(at)),
            Value::from(address),
            Value::from(name),
        ],
    );
}

/// One device's properties.
type Properties = BTreeMap<String, Value>;

/// What the mock's BlueZ holds and does.
struct State {
    adapter: Properties,
    devices: BTreeMap<String, Properties>,
    pairing: Pairing,
    flood: u32,
    /// The method the flood comes before the answer to: `Set`, `Pair` or
    /// `Connect`, whichever comes first, where the test named none.
    flood_at: Option<String>,
    /// A device that bonds just before BlueZ answers the agent's release.
    bond_on_release: Option<String>,
    /// What it refuses once, as the test tells it with `Refuse`: the
    /// next radio switched (`Power`), default agent (`Default`), device
    /// trusted (`Trust`), reading of what it holds (`Objects`), agent
    /// unregistered (`Unregister`), adapter made visible
    /// (`Discoverable`) or search started (`Discovery`), or -- the agent unregistered, and yet
    /// the answer an error, as one the client never had -- the next
    /// `UnregisterAgent` (`Unregistered`).
    refusing: BTreeSet<String>,
    /// Whether the test told it to leave while it waited for the agent.
    leaving: bool,
    /// Whether the call just answered is to be left unanswered.
    withheld: bool,
    /// What it does once, as the test tells it: withdraw the question its
    /// agent is asked, as BlueZ does when the device gives up
    /// (`Withdraw`), and let the next device removed linger past the
    /// answer, as BlueZ keeps one it disconnects first -- the answer sent,
    /// then a change of the device, and only then its removal (`Linger`),
    /// and end the pairing whose digits are shown (`Typed`).
    once: BTreeSet<String>,
    seen: Arc<Mutex<Seen>>,
}

impl Mock {
    /// The mock on `bus`, holding `org.bluez`, pairing as `pairing`.
    pub(crate) fn start(bus: &Bus, pairing: Pairing) -> Self {
        let mut connection = connected(bus);
        let unique = connection.unique_name().to_string();
        let seen = Arc::new(Mutex::new(Seen::default()));
        let state = State {
            adapter: [
                ("Address", Value::from("00:1A:7D:DA:71:00")),
                ("Alias", Value::from("laptop")),
                ("Powered", Value::from(false)),
                ("Discoverable", Value::from(false)),
                ("DiscoverableTimeout", Value::from(120_u32)),
                ("Discovering", Value::from(false)),
            ]
            .into_iter()
            .map(|(name, value)| (name.to_owned(), value))
            .collect(),
            devices: BTreeMap::from([(HEADSET.to_owned(), device("00:1A:7D:DA:71:13", "Headset"))]),
            pairing,
            flood: 0,
            flood_at: None,
            bond_on_release: None,
            refusing: BTreeSet::new(),
            leaving: false,
            withheld: false,
            once: BTreeSet::new(),
            seen: Arc::clone(&seen),
        };
        let (named, told) = mpsc::channel();
        let thread = std::thread::spawn(move || {
            let mut state = state;
            assert_eq!(
                connection
                    .request_name(
                        const { ReverseDomainName::standard(Standard::BlueZ, "org.bluez") },
                        4,
                        PATIENCE,
                    )
                    .expect("the name"),
                1
            );
            named.send(()).expect("told");
            state.serve(&mut connection);
        });
        atomos_testkit::waited::received(&told, Timeout::Answer).expect("the mock holds org.bluez");
        Self {
            thread: Some(thread),
            address: bus.address().to_owned(),
            unique,
            seen,
        }
    }

    /// `member` of the control interface called with `body`, and answered.
    pub(crate) fn control(&self, member: &str, body: Vec<Value>) {
        let mut connection = Connection::open(&self.address, PATIENCE).expect("a connection");
        let call = Message::method_call(CONTROL_PATH, member)
            .and_then(|call| call.with_interface(CONTROL_INTERFACE))
            .and_then(|call| call.with_destination(&self.unique))
            .and_then(|call| call.with_body(body))
            .expect("a call");
        connection
            .call(&call, PATIENCE)
            .unwrap_or_else(|error| panic!("{member}: {}", atomos_error::said(&error)));
    }

    /// A copy of what it saw.
    pub(crate) fn calls(&self) -> Vec<String> {
        self.seen.lock().expect("seen").calls.clone()
    }
}

impl Drop for Mock {
    fn drop(&mut self) {
        if let Some(thread) = self.thread.take() {
            // Told to leave whether the test passed or not, so that a
            // failed test ends rather than waits for the mock's thread;
            // and off the bus when this returns, as the bus says, so that
            // what follows -- another BlueZ, a reading again -- finds the
            // name free.
            let Ok(mut watching) = Connection::open(&self.address, PATIENCE) else {
                return;
            };
            let leaving = MatchRule::new()
                .kind(Kind::Signal)
                .member("NameOwnerChanged")
                .and_then(|rule| rule.argument(0, "org.bluez"))
                .map_err(atomos_dbus::connection::Error::from)
                .and_then(|rule| watching.add_match(&rule, PATIENCE));
            let call = Message::method_call(CONTROL_PATH, "Leave")
                .and_then(|call| call.with_interface(CONTROL_INTERFACE))
                .and_then(|call| call.with_destination(&self.unique))
                .map_err(atomos_dbus::connection::Error::from);
            let left = leaving
                .and(call)
                .and_then(|call| watching.call(&call, PATIENCE));
            if left.is_ok() {
                let _ = thread.join();
                while let Ok(Some(changed)) = watching.receive(PATIENCE) {
                    let owner = changed
                        .body()
                        .ok()
                        .and_then(|body| body.get(2).and_then(Value::string).map(str::to_owned));
                    if owner.as_deref() == Some("") {
                        break;
                    }
                }
            }
        }
    }
}

/// A device's properties: neither paired nor connected.
pub(crate) fn device(address: &str, name: &str) -> Properties {
    [
        ("Adapter", Value::ObjectPath(path(HCI0))),
        ("Address", Value::from(address)),
        ("Name", Value::from(name)),
        ("Alias", Value::from(name)),
        ("Icon", Value::from("audio-headset")),
        ("Paired", Value::from(false)),
        ("Bonded", Value::from(false)),
        ("Trusted", Value::from(false)),
        ("Blocked", Value::from(false)),
        ("Connected", Value::from(false)),
    ]
    .into_iter()
    .map(|(name, value)| (name.to_owned(), value))
    .collect()
}

impl State {
    /// Calls answered until the test says to leave.
    fn serve(&mut self, connection: &mut Connection) {
        loop {
            let message = match connection.receive(PATIENCE) {
                Ok(Some(message)) => message,
                Ok(None) => continue,
                Err(_) => return,
            };
            if self.served(connection, &message) {
                return;
            }
        }
    }

    /// `message` answered where it is a call: whether the test said to
    /// leave.
    fn served(&mut self, connection: &mut Connection, message: &Message) -> bool {
        if message.kind() != Kind::MethodCall {
            return false;
        }
        let interface = message.interface().map_or_default(ToString::to_string);
        let member = message.member().map_or_default(ToString::to_string);
        if interface == CONTROL && member == "Leave" {
            let reply = Message::method_return(message).expect("an answer");
            connection.send(&reply, PATIENCE).expect("answered");
            self.leaving = true;
            return true;
        }
        self.seen
            .lock()
            .expect("seen")
            .calls
            .push(format!("{interface}.{member}"));
        if interface != CONTROL {
            self.seen.lock().expect("seen").client = message.sender().map(ToString::to_string);
        }
        let reply = self.answer(connection, message, &interface, &member);
        if self.leaving {
            // Gone without answering, as a BlueZ that stops does.
            return true;
        }
        if std::mem::take(&mut self.withheld) {
            return false;
        }
        connection.send(&reply, PATIENCE).expect("answered");
        false
    }

    /// The answer to `call`, after what it does.
    fn answer(
        &mut self,
        connection: &mut Connection,
        call: &Message,
        interface: &str,
        member: &str,
    ) -> Message {
        let at = call.path().map_or_default(ToString::to_string);
        let body = call.body().expect("a body").to_vec();
        let ok = || Message::method_return(call).expect("an answer");
        let failed = |name: &str| Message::error(call, bluez_error(name), name).expect("an error");
        match (interface, member) {
            ("org.freedesktop.DBus.ObjectManager", "GetManagedObjects") => {
                if self.refusing.remove("Objects") {
                    return failed("Failed");
                }
                ok().with_body(vec![self.objects()]).expect("a body")
            }
            ("org.freedesktop.DBus.Properties", "Set") => self.set(connection, call, &at, &body),
            ("org.bluez.Adapter1", "SetDiscoveryFilter" | "StopDiscovery")
            | ("org.bluez.Device1", "Disconnect" | "CancelPairing") => ok(),
            ("org.bluez.Adapter1", "StartDiscovery") => {
                if self.refusing.remove("Discovery") {
                    return failed("NotReady");
                }
                self.change(
                    connection,
                    HCI0,
                    "org.bluez.Adapter1",
                    vec![("Discovering".to_owned(), Value::from(true))],
                );
                ok()
            }
            ("org.bluez.Adapter1", "RemoveDevice") => self.remove(connection, call, &body),
            ("org.bluez.AgentManager1", "RequestDefaultAgent") => {
                if self.refusing.remove("Default") {
                    return failed("DoesNotExist");
                }
                self.flooded(connection, member);
                ok()
            }
            ("org.bluez.AgentManager1", "UnregisterAgent") => {
                if self.refusing.remove("Unregister") {
                    return failed("Failed");
                }
                if let Some(at) = self.bond_on_release.take() {
                    self.bonded(connection, &at);
                }
                if self.seen.lock().expect("seen").agent.take().is_none() {
                    return failed("DoesNotExist");
                }
                if self.refusing.remove("Unregistered") {
                    return failed("Failed");
                }
                ok()
            }
            ("org.bluez.AgentManager1", "RegisterAgent") => {
                let sender = call.sender().map_or_default(ToString::to_string);
                let agent = body
                    .first()
                    .and_then(Value::object_path)
                    .map(ToString::to_string);
                let capability = body.get(1).and_then(Value::string).map(str::to_owned);
                self.seen.lock().expect("seen").agent = Some((
                    sender,
                    agent.unwrap_or_default(),
                    capability.unwrap_or_default(),
                ));
                ok()
            }
            ("org.bluez.Device1", "Pair") => self.pair(connection, call, &at),
            ("org.bluez.Device1", "Connect") => {
                self.flooded(connection, "Connect");
                let name = self.devices.get(&at).and_then(|held| held.get("Name"));
                self.withheld = name == Some(&Value::from(TRYING));
                let far = name == Some(&Value::from(FAR_AWAY));
                if far {
                    return failed("ConnectionAttemptFailed");
                }
                self.change(
                    connection,
                    &at,
                    "org.bluez.Device1",
                    vec![("Connected".to_owned(), Value::from(true))],
                );
                ok()
            }
            (CONTROL, _) => self.control(connection, call, member, &body),
            _ => Message::error(call, UNKNOWN_METHOD, member).expect("an error"),
        }
    }

    /// `Set` of the property `body` names on `at`.
    fn set(
        &mut self,
        connection: &mut Connection,
        call: &Message,
        at: &str,
        body: &[Value],
    ) -> Message {
        let ok = || Message::method_return(call).expect("an answer");
        let failed = |name: &str| Message::error(call, bluez_error(name), name).expect("an error");
        let (Some(on), Some(property), Some(value)) = (
            body.first().and_then(Value::string),
            body.get(1).and_then(Value::string),
            body.get(2).and_then(Value::variant),
        ) else {
            return failed("InvalidArguments");
        };
        if property == "Powered" && self.refusing.remove("Power") {
            return failed("Blocked");
        }
        if property == "Trusted" && self.refusing.remove("Trust") {
            return failed("Failed");
        }
        if property == "Discoverable" && self.refusing.remove("Discoverable") {
            return failed("Blocked");
        }
        self.seen
            .lock()
            .expect("seen")
            .sets
            .push(format!("{on}.{property}={value:?}"));
        self.flooded(connection, "Set");
        self.change(
            connection,
            at,
            on,
            vec![(property.to_owned(), value.clone())],
        );
        ok()
    }

    /// `RemoveDevice` of the device `body` names.
    fn remove(&mut self, connection: &mut Connection, call: &Message, body: &[Value]) -> Message {
        let ok = || Message::method_return(call).expect("an answer");
        let failed = |name: &str| Message::error(call, bluez_error(name), name).expect("an error");

        let gone = body
            .first()
            .and_then(Value::object_path)
            .map(ToString::to_string);
        match gone.and_then(|gone| self.devices.remove(&gone).map(|_| gone)) {
            Some(gone) => {
                let signal = Message::signal("/", OBJECT_MANAGER, "InterfacesRemoved")
                    .and_then(|signal| {
                        signal.with_body(vec![
                            Value::ObjectPath(path(&gone)),
                            strings(&["org.bluez.Device1"]),
                        ])
                    })
                    .expect("a signal");
                if self.once.remove("Linger") {
                    connection.send(&ok(), PATIENCE).expect("answered");
                    self.change(
                        connection,
                        &gone,
                        "org.bluez.Device1",
                        vec![("Connected".to_owned(), Value::from(false))],
                    );
                    self.withheld = true;
                }
                connection.send(&signal, PATIENCE).expect("sent");
                ok()
            }
            None => failed("DoesNotExist"),
        }
    }

    /// A call of the control interface the test steers the mock by.
    fn control(
        &mut self,
        connection: &mut Connection,
        call: &Message,
        member: &str,
        body: &[Value],
    ) -> Message {
        let ok = || Message::method_return(call).expect("an answer");
        match member {
            "AddDevice" => {
                let (Some(at), Some(address), Some(name)) = (
                    body.first().and_then(Value::object_path),
                    body.get(1).and_then(Value::string),
                    body.get(2).and_then(Value::string),
                ) else {
                    return Message::error(call, bluez_error("InvalidArguments"), "AddDevice")
                        .expect("an error");
                };
                let properties_of = device(address, name);
                self.devices.insert(at.to_string(), properties_of.clone());
                let signal = Message::signal("/", OBJECT_MANAGER, "InterfacesAdded")
                    .and_then(|signal| {
                        signal.with_body(vec![
                            Value::ObjectPath(at.clone()),
                            interfaces(vec![(
                                "org.bluez.Device1".to_owned(),
                                properties(properties_of.into_iter().collect()),
                            )]),
                        ])
                    })
                    .expect("a signal");
                connection.send(&signal, PATIENCE).expect("sent");
                ok()
            }
            "Flood" => {
                self.flood = body.first().and_then(Value::uint32).unwrap_or_default();
                self.flood_at = body.get(1).and_then(Value::string).map(str::to_owned);
                ok()
            }
            "BondOnRelease" => {
                self.bond_on_release = body
                    .first()
                    .and_then(Value::object_path)
                    .map(ToString::to_string);
                ok()
            }
            "Refuse" => {
                let what = body.first().and_then(Value::string).unwrap_or_default();
                self.refusing.insert(what.to_owned());
                ok()
            }
            "Bond" => {
                let at = body
                    .first()
                    .and_then(Value::object_path)
                    .map_or_default(ToString::to_string);
                self.bonded(connection, &at);
                ok()
            }
            "Garble" => {
                // A change of two properties, the second of another type
                // than BlueZ's API gives it: refused after the first.
                let signal = Message::signal(HEADSET, PROPERTIES, "PropertiesChanged")
                    .and_then(|signal| {
                        signal.with_body(vec![
                            Value::from("org.bluez.Device1"),
                            properties(vec![
                                ("Alias".to_owned(), Value::from("Garbled")),
                                ("Paired".to_owned(), Value::from("yes")),
                            ]),
                            strings(&[]),
                        ])
                    })
                    .expect("a signal");
                connection.send(&signal, PATIENCE).expect("sent");
                ok()
            }
            "Ask" => {
                self.asked_by_device(connection, body);
                ok()
            }
            "Linger" | "Typed" | "Withdraw" => {
                // Done once: the question waited for withdrawn once its
                // answer is sent (`ask`), the next device removed after
                // its answer (`remove`).
                self.once.insert(member.to_owned());
                ok()
            }
            "Hide" => {
                // The discoverable time up, as BlueZ ends it.
                self.change(
                    connection,
                    HCI0,
                    "org.bluez.Adapter1",
                    vec![("Discoverable".to_owned(), Value::from(false))],
                );
                ok()
            }
            _ => Message::error(call, UNKNOWN_METHOD, member).expect("an error"),
        }
    }

    /// A device's own ask to pair, as a phone asks that found the machine:
    /// by the method `body` names after the device, `RequestConfirmation`
    /// where it names none; bonded where the agent agreed, and what it
    /// answered kept.
    fn asked_by_device(&mut self, connection: &mut Connection, body: &[Value]) {
        let device = body
            .first()
            .and_then(Value::object_path)
            .map_or_default(ToString::to_string);
        let method = body
            .get(1)
            .and_then(Value::string)
            .unwrap_or("RequestConfirmation")
            .to_owned();
        let asked = Value::ObjectPath(path(&device));
        let arguments = match method.as_str() {
            "RequestConfirmation" => vec![asked, Value::from(1_u32)],
            "DisplayPasskey" => vec![asked, Value::from(1_u32), Value::Uint16(0)],
            _ => vec![asked],
        };
        let answered = self.ask(connection, &method, arguments);
        // A device whose pairing fails on its own side once the person
        // answered: told by a third argument, `fails`.
        let fails = body.get(2).and_then(Value::string) == Some("fails");
        if !fails && (answered == "ok" || answered.parse::<u32>().is_ok()) {
            self.bonded(connection, &device);
        }
        self.seen.lock().expect("seen").unsolicited.push(answered);
    }

    /// `Pair` of the device at `at`, the way the test chose.
    fn pair(&mut self, connection: &mut Connection, call: &Message, at: &str) -> Message {
        let device = Value::ObjectPath(path(at));
        let answered = match self.pairing {
            Pairing::Fail(name) => {
                self.flooded(connection, "Pair");
                return Message::error(call, bluez_error(name), "it failed").expect("an error");
            }
            Pairing::Compare(passkey) => self.ask(
                connection,
                "RequestConfirmation",
                vec![device, Value::from(passkey)],
            ),
            Pairing::Enter => self.ask(connection, "RequestPasskey", vec![device]),
            Pairing::Allow => self.ask(connection, "RequestAuthorization", vec![device]),
            Pairing::Withdrawn => {
                let agent = self.seen.lock().expect("seen").agent.clone();
                let (client, at, _) = agent.expect("an agent");
                let question = Message::method_call(&at, "RequestConfirmation")
                    .and_then(|question| question.with_interface(AGENT))
                    .and_then(|question| question.with_destination(&client))
                    .and_then(|question| question.with_body(vec![device, Value::from(1_u32)]))
                    .expect("a call");
                connection.send(&question, PATIENCE).expect("asked");
                self.ask(connection, "Cancel", Vec::new());
                return Message::error(call, bluez_error("AuthenticationCanceled"), "withdrawn")
                    .expect("an error");
            }
            Pairing::Show(passkey) => {
                let shown = self.ask(
                    connection,
                    "DisplayPasskey",
                    vec![device, Value::from(passkey), Value::Uint16(0)],
                );
                if shown == "ok" {
                    self.typed(connection)
                } else {
                    shown
                }
            }
        };
        let right = match self.pairing {
            Pairing::Enter => answered == "123456",
            _ => answered == "ok",
        };
        if !right {
            return Message::error(call, bluez_error("AuthenticationRejected"), &answered)
                .expect("an error");
        }
        self.flooded(connection, "Pair");
        self.bonded(connection, at);
        Message::method_return(call).expect("an answer")
    }

    /// "ok" once the test says the digits shown were typed on the device,
    /// every call answered meanwhile; "left" where it said to leave.
    fn typed(&mut self, connection: &mut Connection) -> String {
        loop {
            let message = connection
                .receive(PATIENCE)
                .expect("the bus")
                .expect("the test says the digits were typed");
            if self.served(connection, &message) {
                return "left".to_owned();
            }
            if self.once.remove("Typed") {
                return "ok".to_owned();
            }
        }
    }

    /// The device at `at` paired and bonded, and signalled.
    fn bonded(&mut self, connection: &mut Connection, at: &str) {
        self.change(
            connection,
            at,
            "org.bluez.Device1",
            vec![
                ("Paired".to_owned(), Value::from(true)),
                ("Bonded".to_owned(), Value::from(true)),
            ],
        );
    }

    /// The registered agent asked `member` with `body`: "ok", the digits
    /// it answered, or the error's name.
    fn ask(&mut self, connection: &mut Connection, member: &str, body: Vec<Value>) -> String {
        let Some((client, agent, _)) = self.seen.lock().expect("seen").agent.clone() else {
            return "no agent".to_owned();
        };
        let call = Message::method_call(&agent, member)
            .and_then(|call| call.with_interface(AGENT))
            .and_then(|call| call.with_destination(&client))
            .and_then(|call| call.with_body(body))
            .expect("a call");
        let serial = connection.send(&call, PATIENCE).expect("asked");
        // Waited for as BlueZ waits for its agent, every other call
        // answered meanwhile -- the test's steering, a stranger's question
        // asked while the person's waits, its word to leave, its word to
        // withdraw the question: `Cancel` sent, and its answer the end.
        let mut cancel = None;
        loop {
            let message = connection
                .receive(PATIENCE)
                .expect("the bus")
                .expect("the agent answers");
            if message.kind() == Kind::MethodCall {
                if self.served(connection, &message) {
                    return "left".to_owned();
                }
                if self.once.remove("Withdraw") {
                    let withdraw = Message::method_call(&agent, "Cancel")
                        .and_then(|call| call.with_interface(AGENT))
                        .and_then(|call| call.with_destination(&client))
                        .expect("a call");
                    cancel = Some(connection.send(&withdraw, PATIENCE).expect("withdrawn"));
                }
                continue;
            }
            if cancel.is_some() && message.reply_serial() == cancel {
                return "withdrawn".to_owned();
            }
            if message.reply_serial() != Some(serial) {
                continue;
            }
            if message.kind() == Kind::Error {
                return message.error_name().map_or_default(ToString::to_string);
            }
            return message
                .body()
                .expect("a body")
                .first()
                .and_then(Value::uint32)
                .map_or_else(|| "ok".to_owned(), |digits| digits.to_string());
        }
    }

    /// What it holds, as `GetManagedObjects` answers.
    fn objects(&self) -> Value {
        let of = |properties_of: &Properties| {
            properties(
                properties_of
                    .iter()
                    .map(|(name, value)| (name.clone(), value.clone()))
                    .collect(),
            )
        };
        let mut objects = vec![
            (
                path("/org/bluez"),
                interfaces(vec![(
                    "org.bluez.AgentManager1".to_owned(),
                    properties(Vec::new()),
                )]),
            ),
            (
                path(HCI0),
                interfaces(vec![("org.bluez.Adapter1".to_owned(), of(&self.adapter))]),
            ),
        ];
        for (at, properties_of) in &self.devices {
            objects.push((
                path(at),
                interfaces(vec![
                    ("org.bluez.Device1".to_owned(), of(properties_of)),
                    (
                        "org.bluez.Battery1".to_owned(),
                        properties(vec![("Percentage".to_owned(), Value::Byte(90))]),
                    ),
                ]),
            ));
        }
        managed(objects)
    }

    /// `changed` properties of `interface` at `at` set, and signalled.
    fn change(
        &mut self,
        connection: &mut Connection,
        at: &str,
        interface: &str,
        changed: Vec<(String, Value)>,
    ) {
        let held = if at == HCI0 {
            Some(&mut self.adapter)
        } else {
            self.devices.get_mut(at)
        };
        if let Some(held) = held {
            held.extend(changed.iter().cloned());
        }
        let signal = Message::signal(at, PROPERTIES, "PropertiesChanged")
            .and_then(|signal| {
                signal.with_body(vec![
                    Value::from(interface),
                    properties(changed),
                    strings(&[]),
                ])
            })
            .expect("a signal");
        connection.send(&signal, PATIENCE).expect("sent");
    }

    /// The flood the test asked for, sent before the answer: signals the
    /// client follows and the model passes over, each 64 KiB.
    fn flooded(&mut self, connection: &mut Connection, before: &str) {
        let here = self
            .flood_at
            .as_deref()
            .map_or(before != "RequestDefaultAgent", |named| named == before);
        if !here {
            return;
        }
        let filler = "x".repeat(64 * 1024);
        for _ in 0..std::mem::take(&mut self.flood) {
            let signal = Message::signal("/", OBJECT_MANAGER, "InterfacesAdded")
                .and_then(|signal| {
                    signal.with_body(vec![
                        Value::ObjectPath(path(HCI0)),
                        interfaces(vec![(
                            "org.bluez.Flood1".to_owned(),
                            properties(vec![("Filler".to_owned(), Value::from(filler.as_str()))]),
                        )]),
                    ])
                })
                .expect("a signal");
            connection.send(&signal, PATIENCE).expect("sent");
        }
    }
}
