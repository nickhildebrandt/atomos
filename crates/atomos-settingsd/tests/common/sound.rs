// SPDX-License-Identifier: GPL-3.0-or-later

//! The person's sound played on a socket of the test's own: a PipeWire
//! daemon of the native protocol's version 3 that holds a graph the test
//! lays out -- sinks, sources, the defaults and the recordings -- and
//! answers a client as PipeWire 1.6's daemon and `WirePlumber` answer one:
//! the core's and the client's information and the globals once the client
//! asks for the registry, a node's information once it is bound and its
//! `Props` as it enumerates them, the `default` metadata's keys once it is
//! bound, a `Done` for each `Sync`; a `Props` set taken and the node's
//! information told again with the parameter's serial turned, as a node
//! tells a parameter changed, and a default set taken into both the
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
use atomos_pipewire::pod::{Text, Value};
use atomos_pipewire::sound::channels::{from_linear, to_linear};
use atomos_syscall::event::{PollFd, PollFlags};

/// The norm, 100 percent, of the volume's cubic scale.
pub(crate) const NORM: u32 = 0x1_0000;

/// The socket's name in the runtime directory.
pub(crate) const SOCKET: &str = "pipewire-0";

/// `SPA_PARAM_Props`.
const PROPS: u32 = 2;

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
}

impl Node {
    /// A device of two channels at `percent` of the norm, unmuted.
    pub(crate) fn stereo(name: &str, description: &str, percent: u32) -> Self {
        Self {
            name: name.to_owned(),
            description: description.to_owned(),
            volumes: vec![NORM * percent / 100; 2],
            muted: false,
            form_factor: None,
        }
    }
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
    /// The default sink's name.
    pub(crate) output: Option<String>,
    /// The default source's name.
    pub(crate) input: Option<String>,
    /// Its recordings, each by its `application.name` where it names one.
    pub(crate) recordings: Vec<Option<String>>,
    /// Each change the daemon took, as `volume output <name> [...]`,
    /// `mute input <name> true`, `default output <name>`.
    pub(crate) changes: Vec<String>,
    /// How many `Done`s the daemon has put into its client's socket: each
    /// counted once the bytes are written, not when the message they answer
    /// is taken -- a change is taken before its sync's `Done` is written,
    /// and the sync may come in a later read.
    pub(crate) dones: usize,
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

    /// How many `Done`s the daemon has written to its client so far.
    pub(crate) fn dones(&self) -> usize {
        self.graph.lock().expect("the graph").dones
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
            // What the poll said of the client it watched is done before
            // another is accepted in its place: a hang-up of the last
            // client, judged after, dropped the one that came in the same
            // round (a third session where the test ended the second,
            // 2026-12-29).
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
            if accepting && let Ok((stream, _)) = listener.accept() {
                // A client that comes takes the place of the last. A flood
                // is written as the socket takes it, never waiting.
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
            let dones = answers
                .iter()
                .filter(|answer| answer.id == 0 && answer.opcode == 1)
                .count();
            self.graph.lock().expect("the graph").dones += dones;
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
            // Node::EnumParams of `Props`.
            (proxy, 2, Some(global)) => {
                client.enumerated = true;
                let sequence = fields.first().cloned().unwrap_or(Value::Int(0));
                match (fields.get(1), self.props(global)) {
                    (Some(Value::Id(PROPS)), Some(props)) => vec![event(
                        proxy,
                        1,
                        vec![
                            sequence,
                            Value::Id(PROPS),
                            Value::Int(0),
                            Value::Int(1),
                            props,
                        ],
                    )],
                    _ => Vec::new(),
                }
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
                let (kind, properties) = described(&graph, object);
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
            Some((_, object)) => {
                let (_, properties) = described(&graph, object);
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
            Object::Metadata => return None,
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

/// The interface and properties of `object`.
fn described(graph: &Graph, object: &Object) -> (&'static str, Vec<(String, String)>) {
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
            ("PipeWire:Interface:Node", properties)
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
