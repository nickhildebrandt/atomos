// SPDX-License-Identifier: Apache-2.0

//! A `wpa_supplicant` of the tests' own on a bus of their own: Debian's
//! `dbus-daemon` started on a socket in a directory of its own with
//! `tests/fixtures/bus/bus.conf` -- nothing of the machine's read -- and a
//! thread that holds `fi.w1.wpa_supplicant1` and answers as hostap 2.10's
//! D-Bus API documents (`doc/dbus.doxygen`): its methods, its errors by
//! name, and its signals in the order it sends them.
//!
//! The air it scans is the test's ([`Point`]): each access point's SSID,
//! the AKM suites its RSN element offers, its capabilities and its
//! passphrase. A join it is asked is judged against that: the network
//! block's secret the access point's, and the states pass as
//! `wpa_supplicant` passes them -- authenticating, associating, the
//! four-way handshake, completed. A secret that is not the access point's
//! fails twice as 2.10 fails it: by the handshake (reason 15) for a
//! pre-shared key, by the access point's refusal of SAE's confirm (status
//! 1, with the state it ended in) for SAE. The test orders the rest
//! ([`Order`]): a roam, a disconnection, the radio switched, the name given
//! up and taken again, a signal of its own making. Its card ([`TestCard`])
//! keeps the addresses it is given, its link taken down and up for one is
//! seen by the supplicant before the next call, as 2.10 sees it, and the
//! card's address at each call is kept with the call. The radio switched
//! off takes the card's link down, as cfg80211 does, and on again brings it
//! up, as 2.10 does.

use std::io::{BufRead as _, BufReader};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use atomos_dbus::connection::{Connection, PROPERTIES};
use atomos_dbus::message::{Kind, Message};
use atomos_dbus::names::ObjectPath;
use atomos_dbus::signature::Type;
use atomos_dbus::value::{Array, Value};
use atomos_namespace::{ReverseDomainName, Standard};
use atomos_network_manager::supplicant::network::dictionary;
use atomos_network_manager::supplicant::{BSS, INTERFACE, PATH, ROOT, SERVICE};
use atomos_network_manager::wifi::card::{self, Card, Hardware};
use atomos_testkit::timeout::Timeout;

/// How long anything on the bus is waited for.
pub(crate) const PATIENCE: Duration = Timeout::Answer.duration();

/// How long the simulated supplicant waits on the bus before it looks at
/// its orders again: its turn, not a bound.
const TURN: Duration = Duration::from_millis(10);

/// The interface the simulated supplicant makes.
pub(crate) const IFACE: &str = "/fi/w1/wpa_supplicant1/Interfaces/0";

/// A bus of the test's own, gone when the test is.
pub(crate) struct Bus {
    daemon: Child,
    _directory: tempfile::TempDir,
    /// Where it is, as a connection is told.
    pub(crate) address: String,
}

impl Bus {
    /// A bus, listening once this returns: `dbus-daemon` says its address
    /// only after it bound its socket (`--print-address`).
    pub(crate) fn start() -> Self {
        // A shallow directory, not CARGO_TARGET_TMPDIR (§5d rule 31):
        // dbus-daemon binds the socket by its path, which deep in a checkout
        // is longer than a socket's address holds (108 bytes).
        let directory =
            atomos_testkit::shallow::directory("wifi").expect("a directory of the test's own");
        let configuration = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/bus/bus.conf");
        let mut daemon = Command::new("dbus-daemon")
            .arg(format!("--config-file={configuration}"))
            .arg("--nofork")
            .arg("--nopidfile")
            .arg("--print-address=1")
            .arg(format!(
                "--address=unix:path={}",
                directory.path().join("bus").display()
            ))
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap_or_else(|error| panic!("dbus-daemon: {}", atomos_error::said(&error)));
        let said = daemon.stdout.take().expect("its standard output");
        let (sender, received) = mpsc::channel();
        std::thread::spawn(move || {
            let mut line = String::new();
            let _ = BufReader::new(said).read_line(&mut line);
            let _ = sender.send(line);
        });
        let address = received
            .recv_timeout(Timeout::Start.duration())
            .expect("dbus-daemon says its address once it listens")
            .trim()
            .to_owned();
        assert!(address.starts_with("unix:path="), "{address}");
        Self {
            daemon,
            _directory: directory,
            address,
        }
    }

    /// A connection to it.
    pub(crate) fn connect(&self) -> Connection {
        Connection::open(&self.address, PATIENCE)
            .unwrap_or_else(|error| panic!("a connection: {}", atomos_error::said(&error)))
    }
}

impl Drop for Bus {
    fn drop(&mut self) {
        let _ = self.daemon.kill();
        let _ = self.daemon.wait();
    }
}

/// An access point in the air.
#[derive(Debug, Clone)]
pub(crate) struct Point {
    /// Its number: its BSSID's last byte and its BSS's path's.
    pub(crate) n: u8,
    /// Its SSID.
    pub(crate) ssid: Vec<u8>,
    /// The AKM suites its RSN element offers, by IEEE's numbers: none for
    /// an open network.
    pub(crate) akms: Vec<u8>,
    /// Its RSN capabilities.
    pub(crate) capabilities: u16,
    /// Its passphrase.
    pub(crate) passphrase: Option<String>,
    /// Whether it hides its SSID: named only to a scan that asks for it.
    pub(crate) hidden: bool,
}

impl Point {
    /// An access point of `ssid` offering `akms`, proved by `passphrase`.
    pub(crate) fn new(n: u8, ssid: &str, akms: &[u8], passphrase: Option<&str>) -> Self {
        Self {
            n,
            ssid: ssid.as_bytes().to_vec(),
            akms: akms.to_vec(),
            capabilities: if akms == [8] { 0xc0 } else { 0x80 },
            passphrase: passphrase.map(str::to_owned),
            hidden: false,
        }
    }

    /// Its BSS's path.
    pub(crate) fn path(&self) -> String {
        format!("{IFACE}/BSSs/{}", self.n)
    }

    /// Its information elements, its SSID's as `named`.
    fn elements(&self, named: bool) -> Vec<u8> {
        let ssid = if named { self.ssid.clone() } else { Vec::new() };
        let mut elements = vec![0, u8::try_from(ssid.len()).expect("an SSID")];
        elements.extend(ssid);
        if self.akms.is_empty() {
            return elements;
        }
        let mut body = vec![1, 0, 0x00, 0x0f, 0xac, 4, 1, 0, 0x00, 0x0f, 0xac, 4];
        body.extend(
            u16::try_from(self.akms.len())
                .expect("a count")
                .to_le_bytes(),
        );
        for akm in &self.akms {
            body.extend([0x00, 0x0f, 0xac, *akm]);
        }
        body.extend(self.capabilities.to_le_bytes());
        elements.extend([48, u8::try_from(body.len()).expect("a length")]);
        elements.extend(body);
        elements.extend([244, 1, 0x20]);
        elements
    }

    /// Its BSS's properties, its SSID's as `named`.
    fn properties(&self, named: bool) -> Value {
        let ssid = if named { self.ssid.clone() } else { Vec::new() };
        dictionary(vec![
            ("BSSID", bytes(&[2, 0, 0, 0, 0, self.n])),
            ("SSID", bytes(&ssid)),
            ("IEs", bytes(&self.elements(named))),
            ("Privacy", (!self.akms.is_empty()).into()),
            ("Mode", "infrastructure".into()),
            ("Frequency", Value::Uint16(2412 + 5 * u16::from(self.n))),
            ("Signal", Value::Int16(-40 - i16::from(self.n))),
        ])
        .expect("a map")
    }
}

/// What the test orders the simulated supplicant.
#[derive(Debug)]
pub(crate) enum Order {
    /// Roam to the access point of this number: associating, then
    /// completed on it.
    Roam(u8),
    /// Disconnected, by the access point's deauthentication (reason 3).
    Drop,
    /// The radio switched off (`interface_disabled`) or on
    /// (`disconnected`).
    Radio(bool),
    /// The name given up: every interface and network gone with it.
    Vanish,
    /// The name taken again.
    Return,
    /// Scans refused as already running.
    Busy(bool),
    /// A signal sent as it is.
    Send(Box<Message>),
    /// The card unplugged (its interface removed, and none made for it
    /// until it is back) or plugged in again.
    Unplug(bool),
    /// An access point come into the air, of which nothing is said until
    /// it is asked about.
    Appear(Box<Point>),
    /// The access point of this number gone from the air (`BSSRemoved`).
    Remove(u8),
    /// The network asks for a secret (`NetworkRequest`).
    Request,
    /// The next call of this method refused as an argument
    /// `wpa_supplicant` does not take (`InvalidArgs`) -- or the next `Set`
    /// of this property refused as 2.10 refuses a setting the card's
    /// driver cannot take (`org.freedesktop.DBus.Error.Failed`).
    Refuse(&'static str),
}

/// What the simulated supplicant was asked: each call's method and body,
/// and the card's address when it came.
#[derive(Debug, Default)]
pub(crate) struct Asked {
    /// The calls, in order.
    pub(crate) calls: Vec<(String, Vec<Value>)>,
    /// The card's address at each call, in the same order.
    pub(crate) addresses: Vec<Option<[u8; 6]>>,
}

impl Asked {
    /// The bodies of the calls of `member`, in order.
    pub(crate) fn of(&self, member: &str) -> Vec<Vec<Value>> {
        self.calls
            .iter()
            .filter(|(asked, _)| asked == member)
            .map(|(_, body)| body.clone())
            .collect()
    }

    /// The card's address at each call of `member`, in order.
    pub(crate) fn from(&self, member: &str) -> Vec<Option<[u8; 6]>> {
        self.calls
            .iter()
            .zip(&self.addresses)
            .filter(|((asked, _), _)| asked == member)
            .map(|(_, address)| *address)
            .collect()
    }
}

/// A card of the tests' own: its addresses, each address it was given, and
/// its link taken down and up for one, seen by the simulated supplicant.
#[derive(Debug, Clone)]
pub(crate) struct TestCard {
    /// Its addresses now.
    pub(crate) hardware: Arc<Mutex<Hardware>>,
    /// The addresses it was given, in order.
    pub(crate) given: Arc<Mutex<Vec<[u8; 6]>>>,
    /// How many new addresses it refuses yet, as a driver may.
    pub(crate) refusing: Arc<Mutex<u32>>,
    /// How often its link went down and up, not yet seen by the supplicant.
    cycles: Arc<Mutex<u32>>,
}

impl TestCard {
    /// A card of permanent address `permanent`, which has it as its address
    /// too, its link's cycles seen by no supplicant.
    pub(crate) fn new(permanent: Option<[u8; 6]>) -> Self {
        Self {
            hardware: Arc::new(Mutex::new(hardware(permanent))),
            given: Arc::new(Mutex::new(Vec::new())),
            refusing: Arc::new(Mutex::new(0)),
            cycles: Arc::new(Mutex::new(0)),
        }
    }

    /// From now on, the next `times` new addresses refused.
    pub(crate) fn refuse(&self, times: u32) {
        *self.refusing.lock().expect("the card") = times;
    }
}

/// A card's addresses: `permanent` its own and its address now, its link
/// up.
fn hardware(permanent: Option<[u8; 6]>) -> Hardware {
    Hardware {
        index: 3,
        address: permanent,
        permanent,
        up: true,
    }
}

/// The permanent address of the tests' cards.
pub(crate) const PERMANENT: [u8; 6] = [0x00, 0x1b, 0x21, 0x0a, 0x0b, 0x0c];

impl Card for TestCard {
    fn hardware(&mut self) -> Result<Hardware, card::Error> {
        Ok(*self.hardware.lock().expect("the card"))
    }

    fn readdress(&mut self, hardware: &Hardware, address: [u8; 6]) -> Result<(), card::Error> {
        let mut refusing = self.refusing.lock().expect("the card");
        if *refusing > 0 {
            *refusing -= 1;
            return Err(card::Error::Absent {
                card: format!("of index {}", hardware.index),
            });
        }
        drop(refusing);
        self.hardware.lock().expect("the card").address = Some(address);
        self.given.lock().expect("the card").push(address);
        if hardware.up {
            *self.cycles.lock().expect("the card") += 1;
        }
        Ok(())
    }
}

/// The simulated supplicant, running.
pub(crate) struct Simulated {
    orders: Sender<(Order, Sender<()>)>,
    /// What it was asked.
    pub(crate) asked: Arc<Mutex<Asked>>,
    /// Its card's link cycles, shared with the card.
    cycles: Arc<Mutex<u32>>,
    /// Its card's addresses, shared with the card.
    hardware: Arc<Mutex<Hardware>>,
    thread: Option<JoinHandle<()>>,
}

impl Simulated {
    /// A supplicant on `bus` with `air` around it, holding its name once
    /// this returns.
    pub(crate) fn start(bus: &Bus, air: Vec<Point>) -> Self {
        let mut connection = bus.connect();
        assert_eq!(
            connection
                .request_name(
                    const { ReverseDomainName::standard(Standard::WpaSupplicant, SERVICE) },
                    4,
                    PATIENCE,
                )
                .expect("the supplicant's name"),
            1
        );
        let (orders, received) = mpsc::channel();
        let asked = Arc::new(Mutex::new(Asked::default()));
        let cycles = Arc::new(Mutex::new(0));
        let hardware = Arc::new(Mutex::new(hardware(Some(PERMANENT))));
        let state = World {
            cycles: Arc::clone(&cycles),
            hardware: Arc::clone(&hardware),
            connection,
            air,
            interface: false,
            unplugged: false,
            idle: "disconnected",
            known: Vec::new(),
            networks: Vec::new(),
            selected: None,
            busy: false,
            refused: None,
            asked: Arc::clone(&asked),
        };
        let thread = std::thread::spawn(move || state.serve(&received));
        Self {
            orders,
            asked,
            cycles,
            hardware,
            thread: Some(thread),
        }
    }

    /// Its card, of permanent address `permanent`, which has it as its
    /// address too: its link taken down and up is seen, and its address at
    /// each call kept.
    pub(crate) fn card(&self, permanent: Option<[u8; 6]>) -> TestCard {
        *self.hardware.lock().expect("the card") = hardware(permanent);
        TestCard {
            cycles: Arc::clone(&self.cycles),
            hardware: Arc::clone(&self.hardware),
            ..TestCard::new(permanent)
        }
    }

    /// The card's address at each call of `member` it was asked.
    pub(crate) fn asked_from(&self, member: &str) -> Vec<Option<[u8; 6]>> {
        self.asked.lock().expect("the record").from(member)
    }

    /// `order` carried out, once this returns.
    pub(crate) fn order(&self, order: Order) {
        let (done, carried_out) = mpsc::channel();
        self.orders
            .send((order, done))
            .expect("the supplicant runs");
        carried_out
            .recv_timeout(PATIENCE)
            .expect("the supplicant carries out its order");
    }

    /// The calls it was asked of `member`.
    pub(crate) fn asked_of(&self, member: &str) -> Vec<Vec<Value>> {
        self.asked.lock().expect("the record").of(member)
    }
}

impl Drop for Simulated {
    fn drop(&mut self) {
        let (closed, _) = mpsc::channel();
        drop(std::mem::replace(&mut self.orders, closed));
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// The supplicant's state.
struct World {
    connection: Connection,
    air: Vec<Point>,
    interface: bool,
    unplugged: bool,
    /// The interface's state while nothing is joined -- `disconnected`, or
    /// `interface_disabled` with the radio off: what `GetAll` says, heard
    /// or not.
    idle: &'static str,
    known: Vec<u8>,
    networks: Vec<Value>,
    selected: Option<usize>,
    busy: bool,
    refused: Option<&'static str>,
    asked: Arc<Mutex<Asked>>,
    /// The card's link taken down and up, not yet seen.
    cycles: Arc<Mutex<u32>>,
    /// The card's addresses.
    hardware: Arc<Mutex<Hardware>>,
}

impl World {
    /// Calls answered and orders carried out until the test lets go of it.
    fn serve(mut self, orders: &Receiver<(Order, Sender<()>)>) {
        loop {
            match orders.try_recv() {
                Ok((order, done)) => {
                    self.carry_out(order);
                    let _ = done.send(());
                }
                Err(mpsc::TryRecvError::Disconnected) => return,
                Err(mpsc::TryRecvError::Empty) => {}
            }
            match self.connection.receive(TURN) {
                Ok(Some(call)) if call.kind() == Kind::MethodCall => self.answer(&call),
                Ok(_) => {}
                Err(_) => return,
            }
        }
    }

    fn carry_out(&mut self, order: Order) {
        match order {
            Order::Roam(n) => {
                self.changed(vec![("State", "associating".into())]);
                self.changed(vec![
                    ("State", "completed".into()),
                    ("CurrentBSS", path(&format!("{IFACE}/BSSs/{n}"))),
                ]);
            }
            Order::Drop => self.changed(vec![
                ("State", "disconnected".into()),
                ("DisconnectReason", Value::Int32(3)),
            ]),
            Order::Radio(on) => {
                self.hardware.lock().expect("the card").up = on;
                self.idle = if on {
                    "disconnected"
                } else {
                    "interface_disabled"
                };
                self.changed(vec![("State", self.idle.into())]);
            }
            Order::Vanish => {
                self.interface = false;
                self.known.clear();
                self.networks.clear();
                let release = Message::method_call("/org/freedesktop/DBus", "ReleaseName")
                    .and_then(|call| call.with_interface("org.freedesktop.DBus"))
                    .and_then(|call| call.with_destination("org.freedesktop.DBus"))
                    .and_then(|call| call.with_body(vec![SERVICE.into()]))
                    .expect("a call");
                self.connection
                    .call(&release, PATIENCE)
                    .expect("the name given up");
            }
            Order::Return => {
                self.connection
                    .request_name(
                        const { ReverseDomainName::standard(Standard::WpaSupplicant, SERVICE) },
                        4,
                        PATIENCE,
                    )
                    .expect("the name taken again");
            }
            Order::Busy(busy) => self.busy = busy,
            Order::Send(signal) => {
                self.connection
                    .send(&signal, PATIENCE)
                    .expect("a signal sent");
            }
            Order::Unplug(unplugged) => {
                self.unplugged = unplugged;
                if unplugged {
                    self.interface = false;
                    self.known.clear();
                    self.networks.clear();
                    self.signal(PATH, ROOT, "InterfaceRemoved", vec![path(IFACE)]);
                }
            }
            Order::Appear(point) => self.air.push(*point),
            Order::Remove(n) => {
                self.known.retain(|known| *known != n);
                let gone = format!("{IFACE}/BSSs/{n}");
                self.signal(IFACE, INTERFACE, "BSSRemoved", vec![path(&gone)]);
            }
            Order::Request => {
                let network = format!("{IFACE}/Networks/0");
                self.signal(
                    IFACE,
                    INTERFACE,
                    "NetworkRequest",
                    vec![
                        path(&network),
                        "PSK_PASSPHRASE".into(),
                        "Passphrase needed".into(),
                    ],
                );
            }
            Order::Refuse(member) => self.refused = Some(member),
        }
    }

    /// `call` answered as `wpa_supplicant` answers it.
    fn answer(&mut self, call: &Message) {
        self.cycled();
        let member = call.member().map_or_else(String::new, ToString::to_string);
        let body = call.body().expect("a body").to_vec();
        let address = self.hardware.lock().expect("the card").address;
        let mut asked = self.asked.lock().expect("the record");
        asked.calls.push((member.clone(), body.clone()));
        asked.addresses.push(address);
        drop(asked);
        if self.refusing(call, &member, &body) {
            return;
        }
        let answer = match member.as_str() {
            "GetInterface" | "CreateInterface" => self.lookup(call, &member, &body),
            "Set" => set(call, &body),
            "GetAll" => self.everything(call),
            "Scan" => {
                if self.busy {
                    refuse(
                        call,
                        "fi.w1.wpa_supplicant1.Interface.ScanError",
                        "Scan request rejected",
                    )
                } else {
                    self.send_reply(&reply(call, vec![]));
                    self.scan(&body);
                    return;
                }
            }
            "RemoveAllNetworks" => {
                self.networks.clear();
                self.selected = None;
                reply(call, vec![])
            }
            "AddNetwork" => {
                self.networks.push(body.first().cloned().expect("a block"));
                reply(
                    call,
                    vec![path(&format!(
                        "{IFACE}/Networks/{}",
                        self.networks.len() - 1
                    ))],
                )
            }
            "SelectNetwork" => {
                let wanted = body
                    .first()
                    .and_then(Value::object_path)
                    .map(ToString::to_string);
                let index = (0..self.networks.len()).find(|index| {
                    wanted.as_deref() == Some(format!("{IFACE}/Networks/{index}").as_str())
                });
                let Some(index) = index else {
                    let refused = refuse(
                        call,
                        "fi.w1.wpa_supplicant1.NetworkUnknown",
                        "There is no such a network in this interface.",
                    );
                    self.send_reply(&refused);
                    return;
                };
                self.selected = Some(index);
                self.send_reply(&reply(call, vec![]));
                self.associate(index);
                return;
            }
            "NetworkReply" => {
                if self.networks.is_empty() {
                    refuse(
                        call,
                        "fi.w1.wpa_supplicant1.NetworkUnknown",
                        "no such network",
                    )
                } else {
                    reply(call, vec![])
                }
            }
            _ => refuse(
                call,
                "org.freedesktop.DBus.Error.UnknownMethod",
                "no such method",
            ),
        };
        self.send_reply(&answer);
    }

    /// `GetInterface` and `CreateInterface` answered: the one interface,
    /// unknown until created, created once.
    fn lookup(&mut self, call: &Message, member: &str, body: &[Value]) -> Message {
        if member == "GetInterface" {
            if self.interface && body.first().and_then(Value::string) == Some("wlan0") {
                reply(call, vec![path(IFACE)])
            } else {
                refuse(
                    call,
                    "fi.w1.wpa_supplicant1.InterfaceUnknown",
                    "wpa_supplicant knows nothing about this interface.",
                )
            }
        } else if self.interface {
            refuse(
                call,
                "fi.w1.wpa_supplicant1.InterfaceExists",
                "wpa_supplicant already controls this interface.",
            )
        } else if self.unplugged {
            refuse(
                call,
                "fi.w1.wpa_supplicant1.UnknownError",
                "wpa_supplicant couldn't grab this interface.",
            )
        } else {
            self.interface = true;
            reply(call, vec![path(IFACE)])
        }
    }

    /// `GetAll` answered: the interface's state and BSSs, or a BSS's
    /// properties.
    fn everything(&self, call: &Message) -> Message {
        let object = call.path().map_or_else(String::new, ToString::to_string);
        if object == IFACE {
            let known: Vec<Value> = self
                .known
                .iter()
                .map(|n| path(&format!("{IFACE}/BSSs/{n}")))
                .collect();
            let map = dictionary(vec![
                ("State", self.idle.into()),
                (
                    "BSSs",
                    Array::new(Type::ObjectPath, known).expect("paths").into(),
                ),
            ])
            .expect("a map");
            return reply(call, vec![map]);
        }
        match self.air.iter().find(|point| point.path() == object) {
            Some(point) => reply(call, vec![point.properties(!point.hidden)]),
            None => refuse(
                call,
                "org.freedesktop.DBus.Error.UnknownObject",
                "no such object",
            ),
        }
    }

    /// A scan of the air: each access point not known yet added, a hidden
    /// one named where the scan asked for it, and the scan's end.
    fn scan(&mut self, body: &[Value]) {
        let asked: Vec<Vec<u8>> = body
            .first()
            .and_then(Value::array)
            .and_then(|map| map.entry("SSIDs"))
            .and_then(Value::variant)
            .and_then(Value::array)
            .map_or_else(Vec::new, |ssids| {
                ssids.items().iter().map(byte_values).collect()
            });
        for point in self.air.clone() {
            let named = !point.hidden || asked.contains(&point.ssid);
            if !self.known.contains(&point.n) {
                self.known.push(point.n);
                self.signal(
                    IFACE,
                    INTERFACE,
                    "BSSAdded",
                    vec![path(&point.path()), point.properties(named)],
                );
            } else if named && point.hidden {
                self.properties_changed(&point.path(), BSS, vec![("SSID", bytes(&point.ssid))]);
            }
        }
        self.signal(IFACE, INTERFACE, "ScanDone", vec![true.into()]);
    }

    fn send_reply(&mut self, reply: &Message) {
        self.connection
            .send(reply, PATIENCE)
            .expect("an answer sent");
    }

    /// The network at `index` joined as `wpa_supplicant` joins it, against the
    /// air.
    fn associate(&mut self, index: usize) {
        let block = self.networks[index].clone();
        let field = |key: &str| {
            block
                .array()
                .and_then(|map| map.entry(key))
                .and_then(Value::variant)
                .cloned()
        };
        let ssid = field("ssid").as_ref().map_or_else(Vec::new, byte_values);
        let management = field("key_mgmt")
            .and_then(|value| value.string().map(str::to_owned))
            .unwrap_or_default();
        let secret = field("sae_password")
            .or_else(|| field("psk"))
            .and_then(|value| value.string().map(str::to_owned));
        let Some(point) = self
            .air
            .iter()
            .filter(|point| point.ssid == ssid && self.known.contains(&point.n))
            .min_by_key(|point| point.n)
            .cloned()
        else {
            return;
        };
        let sae = management.split(' ').any(|word| word == "SAE") && point.akms.contains(&8);
        if point.passphrase == secret {
            for state in ["authenticating", "associating", "4way_handshake"] {
                self.changed(vec![("State", state.into())]);
            }
            let mode = if sae {
                "SAE"
            } else if management.contains("WPA-PSK") {
                "WPA2-PSK"
            } else {
                management.as_str()
            };
            self.changed(vec![
                ("State", "completed".into()),
                ("CurrentBSS", path(&point.path())),
                ("CurrentAuthMode", mode.into()),
            ]);
            return;
        }
        for _ in 0..2 {
            if sae {
                // As 2.10 says it (sme.c, events.c of Debian's
                // 2:2.10-24+deb13u2): each authentication frame's status is
                // flushed at once; the access point's commit is accepted (0),
                // and its refusal of the confirm (1, hostapd's answer to a
                // confirm of another password) arrives with the state
                // `sme_event_auth` set before it, in one change.
                self.changed(vec![("State", "authenticating".into())]);
                self.changed(vec![("AuthStatusCode", Value::Int32(0))]);
                self.changed(vec![
                    ("State", "disconnected".into()),
                    ("AuthStatusCode", Value::Int32(1)),
                ]);
            } else {
                for state in ["authenticating", "associating", "4way_handshake"] {
                    self.changed(vec![("State", state.into())]);
                }
                self.changed(vec![
                    ("State", "disconnected".into()),
                    ("DisconnectReason", Value::Int32(15)),
                ]);
            }
        }
    }

    /// Whether `call` of `member` is the one the test ordered refused: if
    /// so, refused.
    fn refusing(&mut self, call: &Message, member: &str, body: &[Value]) -> bool {
        let property = body.get(1).and_then(Value::string);
        if self.refused != Some(member)
            && !(member == "Set" && self.refused.is_some() && self.refused == property)
        {
            return false;
        }
        let refused = if self.refused == property {
            refuse(
                call,
                "org.freedesktop.DBus.Error.Failed",
                "failed to set up MAC address randomization for scan",
            )
        } else {
            refuse(
                call,
                "fi.w1.wpa_supplicant1.InvalidArgs",
                "invalid message format",
            )
        };
        self.refused = None;
        self.send_reply(&refused);
        true
    }

    /// The card's link taken down for its address and brought up, as the
    /// supplicant sees it before its next call: the interface disabled, and
    /// enabled again (2.10's `EVENT_INTERFACE_ENABLED`: disconnected, its
    /// address read anew).
    fn cycled(&mut self) {
        let cycles = std::mem::take(&mut *self.cycles.lock().expect("the card"));
        for _ in 0..cycles {
            self.changed(vec![("State", "interface_disabled".into())]);
            self.changed(vec![("State", self.idle.into())]);
        }
    }

    /// The interface's properties changed.
    fn changed(&mut self, entries: Vec<(&str, Value)>) {
        self.properties_changed(IFACE, INTERFACE, entries);
    }

    fn properties_changed(&mut self, object: &str, interface: &str, entries: Vec<(&str, Value)>) {
        let map = dictionary(entries).expect("a map");
        let invalidated = Array::new(Type::String, vec![]).expect("no names");
        self.signal(
            object,
            PROPERTIES,
            "PropertiesChanged",
            vec![interface.into(), map.clone(), invalidated.into()],
        );
        // The deprecated signal of the interface's own, which 2.10 sends too.
        self.signal(object, interface, "PropertiesChanged", vec![map]);
    }

    fn signal(&mut self, object: &str, interface: &str, member: &str, body: Vec<Value>) {
        let signal = Message::signal(object, interface, member)
            .and_then(|signal| signal.with_body(body))
            .expect("a signal");
        self.connection
            .send(&signal, PATIENCE)
            .expect("a signal sent");
    }
}

/// The settings an interface takes.
const SETTINGS: [&str; 5] = [
    "Pmf",
    "SaePwe",
    "BSSExpireAge",
    "BSSExpireCount",
    "MACAddressRandomizationMask",
];

/// `Set` answered: a setting the driver gives taken, any other refused.
fn set(call: &Message, body: &[Value]) -> Message {
    let property = body.get(1).and_then(Value::string).unwrap_or_default();
    if SETTINGS.contains(&property) {
        reply(call, vec![])
    } else {
        refuse(
            call,
            "fi.w1.wpa_supplicant1.InvalidArgs",
            "no such property",
        )
    }
}

/// `call` answered with `values`.
fn reply(call: &Message, values: Vec<Value>) -> Message {
    Message::method_return(call)
        .and_then(|reply| reply.with_body(values))
        .expect("a reply")
}

/// `call` refused with the error `name`, saying `text`.
fn refuse(call: &Message, name: &str, text: &str) -> Message {
    Message::error(call, name, text).expect("an error")
}

/// An `o`.
pub(crate) fn path(text: &str) -> Value {
    Value::ObjectPath(ObjectPath::read(text).expect("a path"))
}

/// An `ay`.
pub(crate) fn bytes(bytes: &[u8]) -> Value {
    Array::new(Type::Byte, bytes.iter().copied().map(Value::Byte).collect())
        .expect("bytes")
        .into()
}

/// The bytes of an `ay`.
pub(crate) fn byte_values(value: &Value) -> Vec<u8> {
    value.array().map_or_else(Vec::new, |array| {
        array
            .items()
            .iter()
            .filter_map(|item| match item {
                Value::Byte(byte) => Some(*byte),
                _ => None,
            })
            .collect()
    })
}
