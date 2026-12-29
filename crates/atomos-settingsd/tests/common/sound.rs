// SPDX-License-Identifier: GPL-3.0-or-later

//! The person's sound played on a socket of the test's own: a PipeWire
//! daemon of the native protocol's version 3 that holds a graph the test
//! lays out -- sinks, sources, the defaults and the recordings -- and
//! answers a client as PipeWire 1.6's daemon and `WirePlumber` answer one:
//! the core's and the client's information and the globals once the client
//! asks for the registry, a node's information once it is bound and its
//! `Props` as it enumerates them, a card's information once it is bound and
//! its profiles and routes as it enumerates them, as ACP lays out a card of
//! one profile, the `default` metadata's keys once it is bound, a `Done` for
//! each `Sync`; a `Props` set taken and the node's information told again
//! with the parameter's serial turned, as a node tells a parameter changed,
//! a `Route` set taken as the port of its device and the card's
//! information told again so, and a default set taken into both the
//! configured key and the one in force, as the session manager does.
//!
//! The messages are read and written with `atomos-pipewire`'s message and
//! POD layers, which `atomos-pipewire`'s own tests hold to `protocol.dox`;
//! what the fake answers -- which objects, which events, in which order --
//! is the test's own, so that the daemon's sound module is held to it.
//!
//! The daemon's thread waits in `poll(2)` on its socket, its client's
//! connection and a socket the test wakes it on: each order the test gives
//! is a byte there.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io::{Read as _, Write as _};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

use atomos_pipewire::message::{self, Footer, Message};
use atomos_pipewire::param::Props;
use atomos_pipewire::pod::{Elements, Object as Pod, Property, Text, Value};
use atomos_pipewire::sound::channels::{from_linear, to_linear};
use atomos_syscall::event::{PollFd, PollFlags};

/// The norm, 100 percent, of the volume's cubic scale.
pub(crate) const NORM: u32 = 0x1_0000;

/// The socket's name in the runtime directory.
pub(crate) const SOCKET: &str = "pipewire-0";

/// `SPA_PARAM_Props`.
const PROPS: u32 = 2;

/// `SPA_PARAM_EnumProfile`, `_Profile`, `_EnumRoute` and `_Route`: a
/// card's parameters.
const ENUM_PROFILE: u32 = 8;
const PROFILE: u32 = 9;
const ENUM_ROUTE: u32 = 12;
const ROUTE: u32 = 13;

/// `SPA_TYPE_OBJECT_ParamProfile` and `_ParamRoute`.
const OBJECT_PROFILE: u32 = 0x4_0007;
const OBJECT_ROUTE: u32 = 0x4_0009;

/// The index of a card's one profile, which every route of it is on.
const ONE_PROFILE: i32 = 1;

/// `SPA_PARAM_INFO_SERIAL`, `_READ` and `_WRITE`.
const SERIAL: i32 = 1;
const READWRITE: i32 = 0b110;

/// `-ENOENT`, as the session manager refuses a node it does not know.
const NO_ENTITY: i32 = -2;

/// The global of the `default` metadata object, and of the client the
/// recordings belong to.
const METADATA: u32 = 30;
const RECORDER: u32 = 31;

/// The first global the nodes are given.
const FIRST_NODE: u32 = 40;

/// A device of the graph.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Node {
    /// Its `node.name`.
    pub(crate) name: String,
    /// Its `node.description`, what a person is shown.
    pub(crate) description: String,
    /// Its volume per channel, on the cubic scale of [`NORM`].
    pub(crate) volumes: Vec<u32>,
    /// Whether it is muted.
    pub(crate) muted: bool,
    /// Its `device.form-factor`, where it says one.
    pub(crate) form_factor: Option<String>,
    /// The card it is a device of, by its place among the graph's cards;
    /// none for a device of no card's.
    pub(crate) card: Option<usize>,
    /// Its ports, each a route of its card.
    pub(crate) ports: Vec<Jack>,
    /// The name of its active port.
    pub(crate) port: Option<String>,
}

impl Node {
    /// A device of two channels at `percent` of the norm, unmuted, of no
    /// card.
    pub(crate) fn stereo(name: &str, description: &str, percent: u32) -> Self {
        Self {
            name: name.to_owned(),
            description: description.to_owned(),
            volumes: vec![NORM * percent / 100; 2],
            muted: false,
            form_factor: None,
            card: None,
            ports: Vec::new(),
            port: None,
        }
    }
}

/// A port of a device: a route of its card.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Jack {
    /// Its name (`analog-output-headphones`).
    pub(crate) name: String,
    /// What a person is shown.
    pub(crate) description: String,
    /// Whether something is plugged in, as SPA numbers it: 0 unknown, 1
    /// not, 2 so.
    pub(crate) available: u32,
}

impl Jack {
    /// A port of `name`, described as `description`, that cannot tell
    /// whether something is plugged in.
    pub(crate) fn new(name: &str, description: &str) -> Self {
        Self {
            name: name.to_owned(),
            description: description.to_owned(),
            available: 0,
        }
    }
}

/// A sound card of the graph: a device of the class `Audio/Device`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Card {
    /// Its `device.name`.
    pub(crate) name: String,
    /// Its `device.description`.
    pub(crate) description: String,
    /// Its `device.form-factor`, where it says one.
    pub(crate) form_factor: Option<String>,
    /// Its `device.bus-path`, where it says one.
    pub(crate) bus_path: Option<String>,
}

/// What the daemon holds, and how it behaves.
#[derive(Debug, Clone, Default)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each a way of a daemon's the tests choose on its own"
)]
pub(crate) struct Graph {
    /// Its sinks.
    pub(crate) outputs: Vec<Node>,
    /// Its sources.
    pub(crate) inputs: Vec<Node>,
    /// Its cards, which its devices name by their place.
    pub(crate) cards: Vec<Card>,
    /// The default sink's name.
    pub(crate) output: Option<String>,
    /// The default source's name.
    pub(crate) input: Option<String>,
    /// Its recordings, each by its `application.name` where it names one.
    pub(crate) recordings: Vec<Option<String>>,
    /// Each change the daemon took, as `volume output <name> [...]`,
    /// `mute input <name> true`, `default output <name>`.
    pub(crate) changes: Vec<String>,
    /// Whether it refuses every change (`-ENOENT`).
    pub(crate) refusing: bool,
    /// Whether it reads what it is sent and answers none of it: a daemon
    /// that hangs.
    pub(crate) silent: bool,
    /// Whether it answers every message with one that breaks the
    /// protocol.
    pub(crate) garbling: bool,
    /// Whether it ends every session once its state was read: after the
    /// `Done` of the first sync that ended an enumeration it tells a change,
    /// and ends the session at the client's next message.
    pub(crate) ending: bool,
    /// Whether it sends its client events without end, as much as its
    /// client's socket takes.
    pub(crate) flooding: bool,
    /// Whether it reads nothing more of what its client sends, until the
    /// client hangs up.
    pub(crate) deaf: bool,
    /// Whether it holds no `default` metadata: a daemon with no session
    /// manager to keep the defaults.
    pub(crate) unmanaged: bool,
}

impl Graph {
    /// A laptop's: its speakers at 50 percent and its microphone at 80, each
    /// the default, and nothing recording.
    pub(crate) fn laptop() -> Self {
        Self {
            outputs: vec![Node::stereo("speakers", "Speakers", 50)],
            inputs: vec![Node::stereo("microphone", "Microphone", 80)],
            output: Some("speakers".to_owned()),
            input: Some("microphone".to_owned()),
            ..Self::default()
        }
    }

    /// The desktop's fixture of sound devices, `machine`, as PipeWire's
    /// daemon has it: its sinks and sources but the monitors, which are
    /// ports of the sinks and no sources here, on their cards, each port a
    /// route, the defaults its own.
    pub(crate) fn of(machine: &atomos_desktop_testkit::sound::Machine) -> Self {
        let nodes: Vec<(bool, Node)> = machine
            .outputs
            .iter()
            .map(|device| (false, device))
            .chain(
                machine
                    .inputs
                    .iter()
                    .filter(|device| !device.monitor)
                    .map(|device| (true, device)),
            )
            .map(|(input, device)| {
                let node = Node {
                    name: device.name.clone(),
                    description: device.description.clone(),
                    volumes: device.volumes.clone(),
                    muted: device.muted,
                    form_factor: device.form_factor.clone(),
                    card: device.card.and_then(|index| {
                        machine.cards.iter().position(|card| card.index == index)
                    }),
                    ports: device
                        .ports
                        .iter()
                        .map(|port| Jack {
                            name: port.name.clone(),
                            description: port.description.clone(),
                            available: atomos_desktop_testkit::sound::spa_availability(port),
                        })
                        .collect(),
                    port: device.port.clone(),
                };
                (input, node)
            })
            .collect();
        let (inputs, outputs): (Vec<_>, Vec<_>) = nodes.into_iter().partition(|(input, _)| *input);
        Self {
            outputs: outputs.into_iter().map(|(_, node)| node).collect(),
            inputs: inputs.into_iter().map(|(_, node)| node).collect(),
            cards: machine
                .cards
                .iter()
                .map(|card| Card {
                    name: card.name.clone(),
                    description: card.description.clone(),
                    form_factor: card.form_factor.clone(),
                    bus_path: card.bus_path.clone(),
                })
                .collect(),
            output: machine.defaults.output.clone(),
            input: machine.defaults.input.clone(),
            ..Self::default()
        }
    }
}

/// A route of a card, as the fake lays its devices' ports out.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Routed {
    /// Its index on the card.
    index: i32,
    /// Whether it records.
    input: bool,
    /// The device it is a port of, by its name.
    node: String,
    /// The device of the card's profile that device is.
    device: i32,
    /// The port.
    jack: Jack,
    /// Whether it is its device's active port.
    active: bool,
}

/// The devices of the card at `card`, each its direction, its name, and
/// the device of the profile it is -- its place among them --, in order.
fn devices_of(graph: &Graph, card: usize) -> Vec<(bool, &Node, i32)> {
    [(false, &graph.outputs), (true, &graph.inputs)]
        .into_iter()
        .flat_map(|(input, nodes)| nodes.iter().map(move |node| (input, node)))
        .filter(|(_, node)| node.card == Some(card))
        .zip(0..)
        .map(|((input, node), device)| (input, node, device))
        .collect()
}

/// The routes of the card at `card`: each port of each of its devices, in
/// order.
fn routes_of(graph: &Graph, card: usize) -> Vec<Routed> {
    let mut routes = Vec::new();
    for (input, node, device) in devices_of(graph, card) {
        for jack in &node.ports {
            routes.push(Routed {
                index: i32::try_from(routes.len()).expect("few"),
                input,
                node: node.name.clone(),
                device,
                jack: jack.clone(),
                active: node.port.as_ref() == Some(&jack.name),
            });
        }
    }
    routes
}

/// A property of a parameter's object.
fn property(key: u32, value: Value) -> Property {
    Property {
        key,
        flags: 0,
        value,
    }
}

/// The card's one profile, of `sinks` and `sources`, available: the
/// enumerated one (`SPA_PARAM_EnumProfile`) or, `active`, the one in force
/// (`SPA_PARAM_Profile`).
fn one_profile(sinks: usize, sources: usize, active: bool) -> Value {
    if active {
        return Value::Object(Pod {
            kind: OBJECT_PROFILE,
            id: PROFILE,
            properties: vec![property(1, Value::Int(ONE_PROFILE))],
        });
    }
    let class = |name: &str, count: usize| {
        Value::Struct(vec![
            string(name),
            Value::Int(i32::try_from(count).expect("few")),
        ])
    };
    Value::Object(Pod {
        kind: OBJECT_PROFILE,
        id: ENUM_PROFILE,
        properties: vec![
            property(1, Value::Int(ONE_PROFILE)),
            property(2, string("output:analog-stereo+input:analog-stereo")),
            property(3, string("Analog Stereo Duplex")),
            property(4, Value::Int(100)),
            property(5, Value::Id(2)),
            property(
                7,
                Value::Struct(vec![
                    Value::Int(2),
                    class("Audio/Sink", sinks),
                    class("Audio/Source", sources),
                ]),
            ),
        ],
    })
}

/// `route` as its parameter: enumerated (`SPA_PARAM_EnumRoute`) or, where
/// `active`, in force on its device (`SPA_PARAM_Route`), its volumes left
/// to its node.
fn route_value(route: &Routed, active: bool) -> Value {
    let mut properties = vec![
        property(1, Value::Int(route.index)),
        property(2, Value::Id(u32::from(!route.input))),
        property(4, string(&route.jack.name)),
        property(5, string(&route.jack.description)),
        property(7, Value::Id(route.jack.available)),
        property(9, Value::Array(Elements::Int(vec![ONE_PROFILE]))),
        property(11, Value::Array(Elements::Int(vec![route.device]))),
    ];
    if active {
        properties.push(property(3, Value::Int(route.device)));
    }
    Value::Object(Pod {
        kind: OBJECT_ROUTE,
        id: if active { ROUTE } else { ENUM_ROUTE },
        properties,
    })
}

/// The values of the parameter `id` of the card at `card`.
fn card_params(graph: &Graph, card: usize, id: u32) -> Vec<Value> {
    let devices = devices_of(graph, card);
    let count = |input: bool| devices.iter().filter(|(is, ..)| *is == input).count();
    match id {
        ENUM_PROFILE => vec![one_profile(count(false), count(true), false)],
        PROFILE => vec![one_profile(0, 0, true)],
        ENUM_ROUTE => routes_of(graph, card)
            .iter()
            .map(|route| route_value(route, false))
            .collect(),
        ROUTE => routes_of(graph, card)
            .iter()
            .filter(|route| route.active)
            .map(|route| route_value(route, true))
            .collect(),
        _ => Vec::new(),
    }
}

/// What the test has the daemon do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Order {
    /// Tell its client what changed.
    Event,
    /// End its client's connection.
    End,
    /// Stop: its socket closed and gone.
    Stop,
}

/// The daemon played.
pub(crate) struct Sound {
    /// What it holds.
    pub(crate) graph: Arc<Mutex<Graph>>,
    /// Its socket's place.
    pub(crate) place: PathBuf,
    /// The orders waiting.
    orders: Arc<Mutex<VecDeque<Order>>>,
    /// The test's end of the wake.
    wake: UnixStream,
    /// How many clients it has had.
    pub(crate) clients: Arc<Mutex<usize>>,
    thread: Option<JoinHandle<()>>,
}

impl Sound {
    /// The daemon, holding `graph`, listening at [`SOCKET`] in the runtime
    /// directory `runtime` once this returns.
    pub(crate) fn start(runtime: &Path, graph: Graph) -> Self {
        std::fs::create_dir_all(runtime).expect("the runtime directory");
        let place = runtime.join(SOCKET);
        let listener = UnixListener::bind(&place).expect("the daemon's socket");
        let graph = Arc::new(Mutex::new(graph));
        let orders = Arc::new(Mutex::new(VecDeque::new()));
        let clients = Arc::new(Mutex::new(0));
        let (wake, woken) = UnixStream::pair().expect("a wake");
        let thread = {
            let (graph, orders, clients) = (
                Arc::clone(&graph),
                Arc::clone(&orders),
                Arc::clone(&clients),
            );
            let place = place.clone();
            std::thread::spawn(move || {
                Daemon {
                    graph: &graph,
                    ids: BTreeMap::new(),
                    client: None,
                }
                .serve(&listener, &place, &woken, &orders, &clients);
            })
        };
        Self {
            graph,
            place,
            orders,
            wake,
            clients,
            thread: Some(thread),
        }
    }

    /// Has the daemon do `order`.
    fn order(&self, order: Order) {
        self.orders.lock().expect("the orders").push_back(order);
        let _ = (&self.wake).write_all(&[1]);
    }

    /// `change` made to the graph, and the client told.
    pub(crate) fn change(&self, change: impl FnOnce(&mut Graph)) {
        change(&mut self.graph.lock().expect("the graph"));
        self.order(Order::Event);
    }

    /// The client's connection ended, as a restarted daemon ends it.
    pub(crate) fn end(&self) {
        self.order(Order::End);
    }

    /// The changes the daemon took, in order.
    pub(crate) fn changes(&self) -> Vec<String> {
        self.graph.lock().expect("the graph").changes.clone()
    }
}

impl Drop for Sound {
    fn drop(&mut self) {
        self.order(Order::Stop);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// What a global of the graph is.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Object {
    /// The `default` metadata.
    Metadata,
    /// A sink (`false`) or source (`true`), by its name.
    Device(bool, String),
    /// A card, by its place among the graph's.
    Card(usize),
    /// A recording, by its place among them.
    Recording(usize),
}

/// The client connected, as the daemon knows it.
struct Client {
    /// Its socket.
    stream: UnixStream,
    /// What came and was not read as a message yet.
    held: Vec<u8>,
    /// Its registry's proxy, once it asked for one.
    registry: Option<u32>,
    /// The globals it was told of.
    told: BTreeSet<u32>,
    /// Its proxies, each the global bound.
    proxies: BTreeMap<u32, u32>,
    /// How often each node's parameters changed: its serial bit.
    serials: BTreeMap<u32, i32>,
    /// Whether an enumeration was answered since the last `Done`.
    enumerated: bool,
    /// Whether it read the state whole, for an ending daemon.
    read_once: bool,
    /// What waits to be written, whole messages the socket took a part of
    /// at most.
    out: Vec<u8>,
}

impl Client {
    /// `bytes` sent after what waits, as far as the socket takes them: a
    /// message is never cut, its rest written before anything after it.
    fn send(&mut self, bytes: &[u8]) {
        self.out.extend_from_slice(bytes);
        while !self.out.is_empty() {
            match self.stream.write(&self.out) {
                Ok(0) | Err(_) => break,
                Ok(count) => {
                    self.out.drain(..count);
                }
            }
        }
    }
}

/// The daemon's state on its thread.
struct Daemon<'graph> {
    /// What it holds.
    graph: &'graph Mutex<Graph>,
    /// The global each object was given, kept over changes.
    ids: BTreeMap<String, u32>,
    /// The client connected.
    client: Option<Client>,
}

impl Daemon<'_> {
    /// The daemon's loop.
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client, and waits for it over poll(2), granted by its file (decisions 0381 and 0149)"
    )]
    fn serve(
        mut self,
        listener: &UnixListener,
        place: &Path,
        woken: &UnixStream,
        orders: &Mutex<VecDeque<Order>>,
        clients: &Mutex<usize>,
    ) {
        // A flood of events, a few thousand bytes of them: `Done`s of no
        // object, which a client lets be.
        let flood: Vec<u8> = std::iter::repeat_n(
            encoded(&event(0, 1, vec![Value::Int(-1), Value::Int(0)])),
            128,
        )
        .flatten()
        .collect();
        loop {
            let (flooding, deaf) = {
                let graph = self.graph.lock().expect("the graph");
                (graph.flooding, graph.deaf)
            };
            let (accepting, reading, waking, writable, hung) = {
                let mut watched = vec![
                    PollFd::new(listener, PollFlags::IN),
                    PollFd::new(woken, PollFlags::IN),
                ];
                if let Some(client) = &self.client {
                    let flags = if flooding {
                        PollFlags::IN | PollFlags::OUT
                    } else if deaf {
                        PollFlags::empty()
                    } else {
                        PollFlags::IN
                    };
                    watched.push(PollFd::new(&client.stream, flags));
                }
                atomos_syscall::event::poll(&mut watched, None).expect("the daemon's wait");
                let ready = |at: usize, wanted: PollFlags| {
                    watched
                        .get(at)
                        .is_some_and(|fd| fd.revents().intersects(wanted))
                };
                (
                    ready(0, PollFlags::IN),
                    ready(2, PollFlags::IN | PollFlags::HUP | PollFlags::ERROR),
                    ready(1, PollFlags::IN),
                    ready(2, PollFlags::OUT),
                    ready(2, PollFlags::HUP | PollFlags::ERROR),
                )
            };
            if waking {
                let mut byte = [0];
                let _ = (&*woken).read(&mut byte);
                let order = orders.lock().expect("the orders").pop_front();
                match order {
                    Some(Order::Event) => self.tell(),
                    Some(Order::End) => self.client = None,
                    Some(Order::Stop) => {
                        let _ = std::fs::remove_file(place);
                        return;
                    }
                    None => {}
                }
            }
            if deaf && hung {
                self.client = None;
            }
            if writable && let Some(client) = &mut self.client {
                // More of the flood once what waits is written.
                let more: &[u8] = if client.out.is_empty() { &flood } else { &[] };
                client.send(more);
            }
            if reading && !deaf {
                self.read();
            }
            // A client that comes takes the place of the last, once what
            // was polled of the last is done: the readiness read above is
            // the last client's, and a read it let onto the new one, whose
            // daemon had sent nothing yet, waited for ever -- the stand-in
            // never took another order, and its client never saw it hang up
            // (31 of 1,600 runs, 2026-12-28, each with that one read). A
            // flood is written as the socket takes it, never waiting.
            if accepting && let Ok((stream, _)) = listener.accept() {
                *clients.lock().expect("the clients") += 1;
                stream.set_nonblocking(flooding).expect("the client's mode");
                self.client = Some(Client {
                    stream,
                    held: Vec::new(),
                    registry: None,
                    told: BTreeSet::new(),
                    proxies: BTreeMap::new(),
                    serials: BTreeMap::new(),
                    enumerated: false,
                    read_once: false,
                    out: Vec::new(),
                });
            }
        }
    }

    /// What the client sent read and answered.
    fn read(&mut self) {
        let Some(client) = &mut self.client else {
            return;
        };
        let mut chunk = vec![0; 64 * 1024];
        let count = match client.stream.read(&mut chunk) {
            Ok(0) | Err(_) => {
                self.client = None;
                return;
            }
            Ok(count) => count,
        };
        client.held.extend_from_slice(&chunk[..count]);
        let (silent, garbling, ending) = {
            let graph = self.graph.lock().expect("the graph");
            (graph.silent, graph.garbling, graph.ending)
        };
        let mut answers = Vec::new();
        while let Some(message) = self.client.as_mut().and_then(whole) {
            if silent {
                continue;
            }
            if garbling {
                // A `Done` whose payload is no struct.
                answers.push(Message {
                    payload: Value::Int(5),
                    ..event(0, 1, Vec::new())
                });
                continue;
            }
            if ending && self.client.as_ref().is_some_and(|client| client.read_once) {
                self.client = None;
                return;
            }
            answers.extend(self.answered(&message));
        }
        if let Some(client) = &mut self.client {
            let bytes: Vec<u8> = answers.iter().flat_map(encoded).collect();
            client.send(&bytes);
        }
    }

    /// What the daemon answers `message`.
    fn answered(&mut self, message: &Message) -> Vec<Message> {
        let fields = match &message.payload {
            Value::Struct(fields) => fields.clone(),
            _ => Vec::new(),
        };
        let int = |at: usize| match fields.get(at) {
            Some(Value::Int(value)) => value.cast_unsigned(),
            _ => u32::MAX,
        };
        let Some(client) = &mut self.client else {
            return Vec::new();
        };
        let bound = client.proxies.get(&message.id).copied();
        match (message.id, message.opcode, bound) {
            // Core::GetRegistry: the daemon and the client, then every
            // global.
            (0, 5, _) => {
                client.registry = Some(int(1));
                let mut told = vec![core_info(), client_info()];
                told.extend(self.globals());
                told
            }
            // Core::Sync: its `Done`; an ending daemon, once the state was
            // read whole, tells a change, and ends the session at the next
            // message.
            (0, 2, _) => {
                let mut told = vec![event(
                    0,
                    1,
                    vec![Value::Int(0), Value::Int(int(1).cast_signed())],
                )];
                let ending = self.graph.lock().expect("the graph").ending;
                if let Some(client) = &mut self.client
                    && std::mem::take(&mut client.enumerated)
                    && ending
                {
                    client.read_once = true;
                    told.extend(self.changed());
                }
                told
            }
            // Core::Destroy: the proxy's id free again.
            (0, 7, _) => {
                client.proxies.remove(&int(0));
                vec![event(0, 4, vec![Value::Int(int(0).cast_signed())])]
            }
            // Registry::Bind: the object's information.
            (id, 1, _) if Some(id) == client.registry => {
                let (global, proxy) = (int(0), int(3));
                client.proxies.insert(proxy, global);
                self.bound(proxy, global)
            }
            // Node::EnumParams of `Props`, Device::EnumParams of a card's
            // profiles and routes: each value, in order.
            (proxy, 2, Some(global)) => {
                client.enumerated = true;
                let sequence = fields.first().cloned().unwrap_or(Value::Int(0));
                let Some(Value::Id(id)) = fields.get(1).cloned() else {
                    return Vec::new();
                };
                (0..)
                    .zip(self.params(global, id))
                    .map(|(index, value)| {
                        event(
                            proxy,
                            1,
                            vec![
                                sequence.clone(),
                                Value::Id(id),
                                Value::Int(index),
                                Value::Int(index + 1),
                                value,
                            ],
                        )
                    })
                    .collect()
            }
            // Device::SetParam of a card's `Route`: a port chosen.
            (proxy, 3, Some(global)) if self.card_at(global).is_some() => {
                self.set_route(message.sequence, proxy, global, fields.get(2))
            }
            // Node::SetParam.
            (proxy, 3, Some(global)) => match fields.get(2).map(Props::of) {
                Some(Ok(props)) => self.set(message.sequence, proxy, global, &props),
                _ => vec![refusal(message.sequence)],
            },
            // Metadata::SetProperty.
            (_, 1, Some(METADATA)) => self.set_default(message.sequence, &fields),
            // Hello, the client's properties, Node::SubscribeParams, Pong.
            _ => Vec::new(),
        }
    }

    /// The object each global of the graph is, by its global.
    fn objects(&mut self) -> Vec<(u32, Object)> {
        let graph = self.graph.lock().expect("the graph").clone();
        let mut objects = Vec::new();
        if !graph.unmanaged {
            objects.push((METADATA, Object::Metadata));
        }
        let mut named = |key: String| {
            let next = FIRST_NODE + u32::try_from(self.ids.len()).expect("few");
            *self.ids.entry(key).or_insert(next)
        };
        for (at, card) in graph.cards.iter().enumerate() {
            objects.push((named(format!("card {}", card.name)), Object::Card(at)));
        }
        for (input, nodes) in [(false, &graph.outputs), (true, &graph.inputs)] {
            for node in nodes {
                let id = named(format!("{input} {}", node.name));
                objects.push((id, Object::Device(input, node.name.clone())));
            }
        }
        for at in 0..graph.recordings.len() {
            objects.push((named(format!("recording {at}")), Object::Recording(at)));
        }
        objects
    }

    /// `Registry::Global` of each object the client was not told of, and
    /// `GlobalRemove` of each it was told of that is gone.
    fn globals(&mut self) -> Vec<Message> {
        let objects = self.objects();
        let graph = self.graph.lock().expect("the graph").clone();
        let Some(client) = &mut self.client else {
            return Vec::new();
        };
        let Some(registry) = client.registry else {
            return Vec::new();
        };
        let mut told = Vec::new();
        let present: BTreeSet<u32> = objects.iter().map(|(id, _)| *id).collect();
        for gone in client.told.difference(&present) {
            told.push(event(registry, 1, vec![Value::Int(gone.cast_signed())]));
        }
        for (id, object) in &objects {
            if client.told.insert(*id) {
                let (kind, properties) = described(&graph, object, &self.ids);
                told.push(event(
                    registry,
                    0,
                    vec![
                        Value::Int(id.cast_signed()),
                        Value::Int(0o710),
                        string(kind),
                        Value::Int(3),
                        dictionary(&properties),
                    ],
                ));
            }
        }
        client.told = present;
        told
    }

    /// The globals told again, and each node bound told its parameters
    /// changed and the metadata its keys: what the test changed.
    fn changed(&mut self) -> Vec<Message> {
        let mut told = self.globals();
        let Some(client) = &self.client else {
            return told;
        };
        let proxies: Vec<(u32, u32)> = client.proxies.iter().map(|(&p, &g)| (p, g)).collect();
        for (proxy, global) in proxies {
            if let Some(client) = &mut self.client {
                *client.serials.entry(global).or_default() ^= SERIAL;
            }
            told.extend(self.bound(proxy, global));
        }
        told
    }

    /// The test's change told.
    fn tell(&mut self) {
        let told = self.changed();
        if let Some(client) = &mut self.client {
            let bytes: Vec<u8> = told.iter().flat_map(encoded).collect();
            client.send(&bytes);
        }
    }

    /// What a proxy of `global` is told once bound: a node's information,
    /// or the metadata's keys.
    fn bound(&mut self, proxy: u32, global: u32) -> Vec<Message> {
        let objects = self.objects();
        let graph = self.graph.lock().expect("the graph").clone();
        let serial = self
            .client
            .as_ref()
            .and_then(|client| client.serials.get(&global).copied())
            .unwrap_or_default();
        match objects.iter().find(|(id, _)| *id == global) {
            Some((_, Object::Metadata)) => {
                let key = |key: &str, name: Option<&String>| {
                    let value = name.map(|name| format!("{{ \"name\": \"{name}\" }}"));
                    event(
                        proxy,
                        0,
                        vec![
                            Value::Int(0),
                            string(key),
                            value
                                .as_ref()
                                .map_or(Value::None, |_| string("Spa:String:JSON")),
                            value.map_or(Value::None, |value| string(&value)),
                        ],
                    )
                };
                vec![
                    key("default.configured.audio.sink", graph.output.as_ref()),
                    key("default.audio.sink", graph.output.as_ref()),
                    key("default.configured.audio.source", graph.input.as_ref()),
                    key("default.audio.source", graph.input.as_ref()),
                ]
            }
            Some((_, object @ Object::Card(_))) => {
                let (_, properties) = described(&graph, object, &self.ids);
                let flags = Value::Int(READWRITE | serial);
                let mut params = vec![Value::Int(4)];
                for id in [ENUM_PROFILE, PROFILE, ENUM_ROUTE, ROUTE] {
                    params.extend([Value::Id(id), flags.clone()]);
                }
                vec![event(
                    proxy,
                    0,
                    vec![
                        Value::Int(global.cast_signed()),
                        Value::Long(0b11),
                        dictionary(&properties),
                        Value::Struct(params),
                    ],
                )]
            }
            Some((_, object)) => {
                let (_, properties) = described(&graph, object, &self.ids);
                vec![event(
                    proxy,
                    0,
                    vec![
                        Value::Int(global.cast_signed()),
                        Value::Int(1),
                        Value::Int(1),
                        Value::Long(0b1_1111),
                        Value::Int(1),
                        Value::Int(1),
                        Value::Id(2),
                        Value::None,
                        dictionary(&properties),
                        Value::Struct(vec![
                            Value::Int(1),
                            Value::Id(PROPS),
                            Value::Int(READWRITE | serial),
                        ]),
                    ],
                )]
            }
            None => Vec::new(),
        }
    }

    /// The `Props` of the node `global`.
    fn props(&mut self, global: u32) -> Option<Value> {
        let objects = self.objects();
        let graph = self.graph.lock().expect("the graph");
        let (volumes, muted) = match &objects.iter().find(|(id, _)| *id == global)?.1 {
            Object::Device(input, name) => {
                let node = listed(&graph, *input)
                    .iter()
                    .find(|node| node.name == *name)?;
                (node.volumes.clone(), node.muted)
            }
            Object::Recording(_) => (vec![NORM; 2], false),
            Object::Metadata | Object::Card(_) => return None,
        };
        let map = if volumes.len() == 1 {
            vec![2]
        } else {
            (3..).take(volumes.len()).collect()
        };
        Some(
            Props {
                volume: Some(1.0),
                mute: Some(muted),
                channel_volumes: Some(volumes.iter().map(|&volume| to_linear(volume)).collect()),
                channel_map: Some(map),
            }
            .value(),
        )
    }

    /// The values of the parameter `id` of `global`: a node's `Props`, a
    /// card's profiles and routes.
    fn params(&mut self, global: u32, id: u32) -> Vec<Value> {
        if let Some(card) = self.card_at(global) {
            let graph = self.graph.lock().expect("the graph");
            return card_params(&graph, card, id);
        }
        if id != PROPS {
            return Vec::new();
        }
        self.props(global).into_iter().collect()
    }

    /// The place among the graph's cards of the card `global`, where it is
    /// one.
    fn card_at(&mut self, global: u32) -> Option<usize> {
        match self.objects().into_iter().find(|(id, _)| *id == global)? {
            (_, Object::Card(at)) => Some(at),
            _ => None,
        }
    }

    /// The route `value` sets on the card `global` through `proxy`, by the
    /// message of `sequence`: its port made its device's active one, and
    /// the card's information told again, or the refusal.
    fn set_route(
        &mut self,
        sequence: u32,
        proxy: u32,
        global: u32,
        value: Option<&Value>,
    ) -> Vec<Message> {
        let Some(card) = self.card_at(global) else {
            return vec![refusal(sequence)];
        };
        let key = |key: u32| match value {
            Some(Value::Object(object)) => object
                .properties
                .iter()
                .find(|property| property.key == key)
                .and_then(|property| match property.value {
                    Value::Int(number) => Some(number),
                    _ => None,
                }),
            _ => None,
        };
        let (Some(index), Some(device)) = (key(1), key(3)) else {
            return vec![refusal(sequence)];
        };
        {
            let mut graph = self.graph.lock().expect("the graph");
            if graph.refusing {
                return vec![refusal(sequence)];
            }
            let Some(route) = routes_of(&graph, card)
                .into_iter()
                .find(|route| route.index == index && route.device == device)
            else {
                return vec![refusal(sequence)];
            };
            if let Some(node) = listed_mut(&mut graph, route.input)
                .iter_mut()
                .find(|node| node.name == route.node)
            {
                node.port = Some(route.jack.name.clone());
            }
            let said = format!(
                "port {} {} {}",
                side(route.input),
                route.node,
                route.jack.name
            );
            graph.changes.push(said);
        }
        if let Some(client) = &mut self.client {
            *client.serials.entry(global).or_default() ^= SERIAL;
        }
        self.bound(proxy, global)
    }

    /// `props` set on the node `global` through `proxy`, by the message of
    /// `sequence`: the node's information told again, or the refusal.
    fn set(&mut self, sequence: u32, proxy: u32, global: u32, props: &Props) -> Vec<Message> {
        let objects = self.objects();
        let Some((_, Object::Device(input, name))) = objects.iter().find(|(id, _)| *id == global)
        else {
            return vec![refusal(sequence)];
        };
        {
            let mut graph = self.graph.lock().expect("the graph");
            if graph.refusing {
                return vec![refusal(sequence)];
            }
            let side = side(*input);
            let mut said = Vec::new();
            let Some(node) = listed_mut(&mut graph, *input)
                .iter_mut()
                .find(|node| node.name == *name)
            else {
                return vec![refusal(sequence)];
            };
            if let Some(volumes) = &props.channel_volumes {
                node.volumes = volumes.iter().map(|&linear| from_linear(linear)).collect();
                said.push(format!("volume {side} {name} {:?}", node.volumes));
            }
            if let Some(muted) = props.mute {
                node.muted = muted;
                said.push(format!("mute {side} {name} {muted}"));
            }
            graph.changes.extend(said);
        }
        if let Some(client) = &mut self.client {
            *client.serials.entry(global).or_default() ^= SERIAL;
        }
        self.bound(proxy, global)
    }

    /// A default set by the message of `sequence`, `fields` its subject,
    /// key, type and value: every proxy of the metadata told its keys, or
    /// the refusal.
    fn set_default(&mut self, sequence: u32, fields: &[Value]) -> Vec<Message> {
        let text = |at: usize| match fields.get(at) {
            Some(Value::String(text)) => text.to_str().map(str::to_owned),
            _ => None,
        };
        let input = match text(1).as_deref() {
            Some("default.configured.audio.sink") => false,
            Some("default.configured.audio.source") => true,
            _ => return vec![refusal(sequence)],
        };
        let name = text(3).and_then(|value| {
            let value: atomos_json::Value = atomos_json::from_str(&value).ok()?;
            value.as_object()?.get("name")?.as_str().map(str::to_owned)
        });
        {
            let mut graph = self.graph.lock().expect("the graph");
            let Some(name) = name.filter(|_| !graph.refusing) else {
                return vec![refusal(sequence)];
            };
            graph
                .changes
                .push(format!("default {} {name}", side(input)));
            if input {
                graph.input = Some(name);
            } else {
                graph.output = Some(name);
            }
        }
        let proxies: Vec<u32> = self.client.as_ref().map_or_else(Vec::new, |client| {
            client
                .proxies
                .iter()
                .filter(|&(_, &global)| global == METADATA)
                .map(|(&proxy, _)| proxy)
                .collect()
        });
        proxies
            .into_iter()
            .flat_map(|proxy| self.bound(proxy, METADATA))
            .collect()
    }
}

/// The next whole message `client` sent, taken out of what it holds.
fn whole(client: &mut Client) -> Option<Message> {
    let second = u32::from_ne_bytes(client.held.get(4..8)?.try_into().ok()?);
    let length = message::HEADER + usize::try_from(second & 0x00FF_FFFF).ok()?;
    let bytes: Vec<u8> = client.held.get(..length)?.to_vec();
    client.held.drain(..length);
    Some(message::read(&bytes).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))))
}

/// The interface and properties of `object`, the cards' globals among
/// `ids`.
fn described(
    graph: &Graph,
    object: &Object,
    ids: &BTreeMap<String, u32>,
) -> (&'static str, Vec<(String, String)>) {
    let pairs = |pairs: &[(&str, &str)]| -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
            .collect()
    };
    match object {
        Object::Metadata => (
            "PipeWire:Interface:Metadata",
            pairs(&[("metadata.name", "default")]),
        ),
        Object::Device(input, name) => {
            let node = listed(graph, *input).iter().find(|node| node.name == *name);
            let mut properties = pairs(&[
                (
                    "media.class",
                    if *input { "Audio/Source" } else { "Audio/Sink" },
                ),
                ("node.name", name),
                (
                    "node.description",
                    node.map_or("", |node| &node.description),
                ),
            ]);
            if let Some(form_factor) = node.and_then(|node| node.form_factor.as_deref()) {
                properties.extend(pairs(&[("device.form-factor", form_factor)]));
            }
            // Its card, and the device of the card's profile it is.
            if let Some((card, at)) = node.and_then(|node| {
                let at = node.card?;
                Some((graph.cards.get(at)?, at))
            }) && let Some(global) = ids.get(&format!("card {}", card.name))
                && let Some((.., device)) = devices_of(graph, at)
                    .into_iter()
                    .find(|(is, listed, _)| *is == *input && listed.name == *name)
            {
                properties.extend([
                    ("device.id".to_owned(), global.to_string()),
                    ("card.profile.device".to_owned(), device.to_string()),
                ]);
            }
            ("PipeWire:Interface:Node", properties)
        }
        Object::Card(at) => {
            let mut properties = pairs(&[("media.class", "Audio/Device")]);
            if let Some(card) = graph.cards.get(*at) {
                properties.extend(pairs(&[
                    ("device.name", &card.name),
                    ("device.description", &card.description),
                ]));
                if let Some(form_factor) = &card.form_factor {
                    properties.extend(pairs(&[("device.form-factor", form_factor)]));
                }
                if let Some(place) = &card.bus_path {
                    properties.extend(pairs(&[("device.bus-path", place)]));
                }
            }
            ("PipeWire:Interface:Device", properties)
        }
        Object::Recording(at) => {
            let recorder = RECORDER.to_string();
            let mut properties = pairs(&[
                ("media.class", "Stream/Input/Audio"),
                ("media.name", "recording"),
                ("client.id", &recorder),
            ]);
            if let Some(Some(application)) = graph.recordings.get(*at) {
                properties.extend(pairs(&[("application.name", application)]));
            }
            ("PipeWire:Interface:Node", properties)
        }
    }
}

/// The devices of a direction, `true` for the inputs.
fn listed(graph: &Graph, input: bool) -> &[Node] {
    if input { &graph.inputs } else { &graph.outputs }
}

/// The devices of a direction, to change.
fn listed_mut(graph: &mut Graph, input: bool) -> &mut Vec<Node> {
    if input {
        &mut graph.inputs
    } else {
        &mut graph.outputs
    }
}

/// A direction's word in the changes.
const fn side(input: bool) -> &'static str {
    if input { "input" } else { "output" }
}

/// `Core::Error` of the message of `sequence`: `-ENOENT`.
fn refusal(sequence: u32) -> Message {
    event(
        0,
        3,
        vec![
            Value::Int(0),
            Value::Int(sequence.cast_signed()),
            Value::Int(NO_ENTITY),
            string("no such node"),
        ],
    )
}

/// `text` as a string's value.
fn string(text: &str) -> Value {
    Value::String(Text::new(text).expect("no zero"))
}

/// A dictionary of `items`, as `protocol.dox` lays one out.
fn dictionary(items: &[(String, String)]) -> Value {
    let mut fields = vec![Value::Int(i32::try_from(items.len()).expect("few"))];
    for (key, value) in items {
        fields.push(string(key));
        fields.push(string(value));
    }
    Value::Struct(fields)
}

/// The event `opcode` to the object `id`, of `fields`.
fn event(id: u32, opcode: u8, fields: Vec<Value>) -> Message {
    Message {
        id,
        opcode,
        sequence: 0,
        descriptors: 0,
        payload: Value::Struct(fields),
        footer: Footer::default(),
    }
}

/// `message` as its bytes.
fn encoded(message: &Message) -> Vec<u8> {
    message
        .encode()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// `Core::Info` of a daemon of version 1.6.
fn core_info() -> Message {
    event(
        0,
        0,
        vec![
            Value::Int(0),
            Value::Int(1),
            string("person"),
            string("host"),
            string("1.6.0"),
            string(SOCKET),
            Value::Long(1),
            dictionary(&[("core.name".to_owned(), SOCKET.to_owned())]),
        ],
    )
}

/// `Client::Info` of the client's own client.
fn client_info() -> Message {
    event(1, 0, vec![Value::Int(35), Value::Long(0), dictionary(&[])])
}
