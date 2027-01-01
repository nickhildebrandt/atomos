// SPDX-License-Identifier: GPL-3.0-or-later

//! The person's sound server played on a socket of the test's own: a
//! `PulseAudio` server of the protocol's version 35 that holds a graph the
//! test lays out -- sinks, sources, the defaults and the recordings -- and
//! answers a client as `pulsecore/protocol-native.c` and PipeWire 1.4's
//! `module-protocol-pulse` answer one: the authentication, the client's
//! name, the subscription, the server's information, the lists of sinks,
//! sources and source outputs, and the volume, muting and default requests,
//! each change followed by an event. Unknown devices are refused with
//! `PA_ERR_NOENTITY`, as the server refuses them.
//!
//! The packets are written and read here, from the protocol's documentation
//! (`pulsecore/tagstruct.h`, `native-common.h`), by code of the test's own:
//! not `atomos-pulseaudio`'s, which the daemon reads them with, so that the
//! two are held to each other.
//!
//! The server's thread waits in `poll(2)` on its socket, its client's
//! connection and a socket the test wakes it on: each order the test gives
//! is a byte there.

use std::collections::VecDeque;
use std::io::{Read as _, Write as _};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

use atomos_syscall::event::{PollFd, PollFlags};

/// The norm, 100 percent: `PA_VOLUME_NORM`.
pub(crate) const NORM: u32 = 0x1_0000;

/// `PA_ERR_ACCESS`.
pub(crate) const ACCESS: u32 = 1;

/// `PA_ERR_NOENTITY`.
pub(crate) const NO_ENTITY: u32 = 5;

/// A device of the graph.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Node {
    /// Its name.
    pub(crate) name: String,
    /// What a person is shown.
    pub(crate) description: String,
    /// Its volume per channel.
    pub(crate) volumes: Vec<u32>,
    /// Whether it is muted.
    pub(crate) muted: bool,
    /// Its active port, where it has one.
    pub(crate) port: Option<String>,
    /// Its `device.form_factor`, where it says one.
    pub(crate) form_factor: Option<String>,
    /// The sink it listens to, where it is a monitor.
    pub(crate) monitor_of: Option<u32>,
}

impl Node {
    /// A device of two channels at `percent` of the norm, unmuted, with its
    /// one port `port`.
    pub(crate) fn stereo(name: &str, description: &str, percent: u32, port: &str) -> Self {
        Self {
            name: name.to_owned(),
            description: description.to_owned(),
            volumes: vec![NORM * percent / 100; 2],
            muted: false,
            port: Some(port.to_owned()),
            form_factor: None,
            monitor_of: None,
        }
    }
}

/// What the server holds, and how it behaves.
#[derive(Debug, Clone, Default)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each a way of a server's the tests choose on its own"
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
    /// Its recordings, each by its `application.id` where it names one.
    pub(crate) recordings: Vec<Option<String>>,
    /// Each change request the server took, as `volume output <name>
    /// [...]`, `mute input <name> true`, `default output <name>`.
    pub(crate) changes: Vec<String>,
    /// Whether it refuses every change with `PA_ERR_NOENTITY`.
    pub(crate) refusing: bool,
    /// Whether it refuses the client (`PA_ERR_ACCESS`) as it
    /// authenticates.
    pub(crate) denying: bool,
    /// Whether it reads what it is sent and answers none of it: a server
    /// that hangs.
    pub(crate) silent: bool,
    /// Whether it sends packets that break the protocol to every request.
    pub(crate) garbling: bool,
    /// Whether it ends every session once its state was read: after the
    /// reading's last part, the list of recordings, it sends an event, and
    /// ends the session at the client's next request.
    pub(crate) ending: bool,
    /// Whether it sends its client events without end, as much as its
    /// client's socket takes.
    pub(crate) flooding: bool,
    /// Whether it reads nothing more of what its client sends, until the
    /// client hangs up.
    pub(crate) deaf: bool,
}

impl Graph {
    /// A laptop's: its speakers at 50 percent and its microphone at 80, each
    /// the default, the speakers' monitor among the sources, and nothing
    /// recording.
    pub(crate) fn laptop() -> Self {
        let mut monitor = Node::stereo(
            "speakers.monitor",
            "Monitor of Speakers",
            100,
            "analog-output-speaker",
        );
        monitor.monitor_of = Some(0);
        Self {
            outputs: vec![Node::stereo(
                "speakers",
                "Speakers",
                50,
                "analog-output-speaker",
            )],
            inputs: vec![
                Node::stereo("microphone", "Microphone", 80, "analog-input-mic"),
                monitor,
            ],
            output: Some("speakers".to_owned()),
            input: Some("microphone".to_owned()),
            ..Self::default()
        }
    }

    /// The devices of a direction, `true` for the inputs.
    fn listed(&mut self, input: bool) -> &mut Vec<Node> {
        if input {
            &mut self.inputs
        } else {
            &mut self.outputs
        }
    }
}

/// What the test has the server do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Order {
    /// Tell its client something changed.
    Event,
    /// End its client's connection.
    End,
    /// Stop: its socket closed and gone.
    Stop,
}

/// The sound server played.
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
    /// The server, holding `graph`, listening at `place` once this returns.
    pub(crate) fn start(place: &Path, graph: Graph) -> Self {
        std::fs::create_dir_all(place.parent().expect("a directory")).expect("its directory");
        let listener = UnixListener::bind(place).expect("the sound server's socket");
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
            let place = place.to_owned();
            std::thread::spawn(move || serve(&listener, &place, &woken, &graph, &orders, &clients))
        };
        Self {
            graph,
            place: place.to_owned(),
            orders,
            wake,
            clients,
            thread: Some(thread),
        }
    }

    /// Has the server do `order`.
    fn order(&self, order: Order) {
        self.orders.lock().expect("the orders").push_back(order);
        let _ = (&self.wake).write_all(&[1]);
    }

    /// `change` made to the graph, and the client told.
    pub(crate) fn change(&self, change: impl FnOnce(&mut Graph)) {
        change(&mut self.graph.lock().expect("the graph"));
        self.order(Order::Event);
    }

    /// The client's connection ended, as a restarted server ends it.
    pub(crate) fn end(&self) {
        self.order(Order::End);
    }

    /// The changes the server took, in order.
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

/// The server's loop.
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own server accepts its own client, and waits for it over poll(2), granted by its file (decisions 0381 and 0149)"
)]
fn serve(
    listener: &UnixListener,
    place: &Path,
    woken: &UnixStream,
    graph: &Mutex<Graph>,
    orders: &Mutex<VecDeque<Order>>,
    clients: &Mutex<usize>,
) {
    let mut client: Option<(UnixStream, Vec<u8>)> = None;
    // Whether the client read the state whole: an ending server ends the
    // session at its next request.
    let mut read_once = false;
    // A flood of events, a few thousand bytes of them.
    let flood: Vec<u8> = std::iter::repeat_with(event).take(128).flatten().collect();
    loop {
        let (flooding, deaf) = {
            let graph = graph.lock().expect("the graph");
            (graph.flooding, graph.deaf)
        };
        let (accepting, reading, waking, writable, hung) = {
            let mut watched = vec![
                PollFd::new(listener, PollFlags::IN),
                PollFd::new(woken, PollFlags::IN),
            ];
            if let Some((stream, _)) = &client {
                let flags = if flooding {
                    PollFlags::IN | PollFlags::OUT
                } else if deaf {
                    PollFlags::empty()
                } else {
                    PollFlags::IN
                };
                watched.push(PollFd::new(stream, flags));
            }
            atomos_syscall::event::poll(&mut watched, None).expect("the server's wait");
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
                Some(Order::Event) => {
                    if let Some((stream, _)) = &mut client {
                        let _ = stream.write_all(&event());
                    }
                }
                Some(Order::End) => client = None,
                Some(Order::Stop) => {
                    let _ = std::fs::remove_file(place);
                    return;
                }
                None => {}
            }
        }
        if deaf && hung {
            client = None;
        }
        if writable && let Some((stream, _)) = &mut client {
            let _ = stream.write(&flood);
        }
        if reading
            && !deaf
            && let Some((stream, held)) = &mut client
        {
            let mut chunk = [0; 4096];
            match stream.read(&mut chunk) {
                Ok(0) | Err(_) => client = None,
                Ok(count) => {
                    held.extend_from_slice(&chunk[..count]);
                    let ending = graph.lock().expect("the graph").ending;
                    let mut answers = Vec::new();
                    let mut whole = false;
                    while let Some((command, tag, values)) = command_of(held) {
                        answers.extend(answered(command, tag, &values, graph));
                        // GET_SOURCE_OUTPUT_INFO_LIST, a reading's last part.
                        whole |= command == 32;
                    }
                    if ending && read_once {
                        client = None;
                        read_once = false;
                        continue;
                    }
                    if ending && whole {
                        answers.extend(event());
                        read_once = true;
                    }
                    let _ = stream.write_all(&answers);
                }
            }
        }
        // A client that comes takes the place of the last, once what was
        // polled of the last is done: the readiness read above is the last
        // client's, and a read it let onto the new one, whose daemon had
        // sent nothing yet, waited for ever -- the stand-in never took
        // another order, and its client never saw it hang up (31 of 1,600
        // runs, 2026-12-28, each with that one read). A flood is written as
        // the socket takes it, never waiting.
        if accepting && let Ok((stream, _)) = listener.accept() {
            *clients.lock().expect("the clients") += 1;
            stream.set_nonblocking(flooding).expect("the client's mode");
            client = Some((stream, Vec::new()));
            read_once = false;
        }
    }
}

/// The next whole command in `held`, taken out of it: its number, its tag
/// and the values after them.
fn command_of(held: &mut Vec<u8>) -> Option<(u32, u32, Vec<u8>)> {
    let length = usize::try_from(u32::from_be_bytes(held.get(..4)?.try_into().ok()?)).ok()?;
    let end = 20 + length;
    let payload = held.get(20..end)?.to_vec();
    held.drain(..end);
    let mut read = Read(&payload, 0);
    let command = read.number();
    let tag = read.number();
    Some((command, tag, payload[read.1..].to_vec()))
}

/// What the server answers the command `command` tagged `tag`, with
/// `values`.
fn answered(command: u32, tag: u32, values: &[u8], graph: &Mutex<Graph>) -> Vec<u8> {
    let mut graph = graph.lock().expect("the graph");
    if graph.silent {
        return Vec::new();
    }
    if graph.garbling {
        // A reply's descriptor on audio's channel.
        return [0_u32, 3, 0, 0, 0]
            .iter()
            .flat_map(|word| word.to_be_bytes())
            .collect();
    }
    let mut read = Read(values, 0);
    let mut reply = Written::default();
    match command {
        // AUTH: the server's version, its shared-memory flags clear.
        8 if graph.denying => return failed(tag, ACCESS),
        8 => reply.number(35),
        // SET_CLIENT_NAME: the client's index.
        9 => reply.number(12),
        // SUBSCRIBE.
        35 => {}
        // GET_SERVER_INFO.
        20 => server(&mut reply, &graph),
        // GET_SINK_INFO_LIST, GET_SOURCE_INFO_LIST.
        22 | 24 => {
            for (index, node) in graph.listed(command == 24).iter().enumerate() {
                device(&mut reply, index, node);
            }
        }
        // GET_SOURCE_OUTPUT_INFO_LIST.
        32 => {
            for application in &graph.recordings {
                recording(&mut reply, application.as_deref());
            }
        }
        // SET_SINK_VOLUME, SET_SOURCE_VOLUME, SET_SINK_MUTE,
        // SET_SOURCE_MUTE: the device by its name, the index invalid.
        36 | 38 | 39 | 40 => {
            read.number();
            let name = read.string();
            let input = command == 38 || command == 40;
            let side = if input { "input" } else { "output" };
            let found = graph
                .listed(input)
                .iter()
                .position(|node| node.name == name);
            let (Some(at), false) = (found, graph.refusing) else {
                return failed(tag, NO_ENTITY);
            };
            let said = if command <= 38 {
                let volumes = read.volumes();
                graph.listed(input)[at].volumes.clone_from(&volumes);
                format!("volume {side} {name} {volumes:?}")
            } else {
                let muted = read.truth();
                graph.listed(input)[at].muted = muted;
                format!("mute {side} {name} {muted}")
            };
            graph.changes.push(said);
        }
        // SET_DEFAULT_SINK, SET_DEFAULT_SOURCE.
        44 | 45 => {
            let name = read.string();
            if graph.refusing {
                return failed(tag, NO_ENTITY);
            }
            let side = if command == 45 { "input" } else { "output" };
            graph.changes.push(format!("default {side} {name}"));
            if command == 45 {
                graph.input = Some(name);
            } else {
                graph.output = Some(name);
            }
        }
        _ => return failed(tag, 2),
    }
    let mut answer = packet(2, tag, &reply.0);
    // A change taken is told, as the server tells every client subscribed.
    if matches!(command, 36 | 38 | 39 | 40 | 44 | 45) {
        answer.extend(event());
    }
    answer
}

/// A packet of the command `command` tagged `tag`, with `values`.
fn packet(command: u32, tag: u32, values: &[u8]) -> Vec<u8> {
    let mut payload = Written::default();
    payload.number(command);
    payload.number(tag);
    payload.0.extend_from_slice(values);
    let length = u32::try_from(payload.0.len()).expect("a short packet");
    let mut bytes: Vec<u8> = [length, u32::MAX, 0, 0, 0]
        .iter()
        .flat_map(|word| word.to_be_bytes())
        .collect();
    bytes.extend(payload.0);
    bytes
}

/// The error `code` answering the command tagged `tag`.
pub(crate) fn failed(tag: u32, code: u32) -> Vec<u8> {
    let mut values = Written::default();
    values.number(code);
    packet(0, tag, &values.0)
}

/// An event: a sink changed (`SUBSCRIBE_EVENT`, its tag invalid).
pub(crate) fn event() -> Vec<u8> {
    let mut values = Written::default();
    values.number(0x10);
    values.number(0);
    packet(66, u32::MAX, &values.0)
}

/// The reply tagged `tag` with `values`.
pub(crate) fn reply(tag: u32, values: &[u8]) -> Vec<u8> {
    packet(2, tag, values)
}

/// The server's information, as version 35 writes it.
fn server(written: &mut Written, graph: &Graph) {
    for text in [
        "PulseAudio (on PipeWire 1.4.2)",
        "15.0.0",
        "person",
        "laptop",
    ] {
        written.string(text);
    }
    written.0.extend_from_slice(&[b'a', 3, 2, 0, 0, 0xbb, 0x80]);
    written.optional(graph.output.as_deref());
    written.optional(graph.input.as_deref());
    written.number(0x1234);
    written.0.extend_from_slice(&[b'm', 2, 1, 2]);
}

/// The server's information of `graph`'s, as a reply's values.
pub(crate) fn server_values(graph: &Graph) -> Vec<u8> {
    let mut written = Written::default();
    server(&mut written, graph);
    written.0
}

/// The devices of a direction of `graph`'s, `true` for the inputs, as a
/// reply's values.
pub(crate) fn devices_values(graph: &mut Graph, input: bool) -> Vec<u8> {
    let mut written = Written::default();
    for (index, node) in graph.listed(input).iter().enumerate() {
        device(&mut written, index, node);
    }
    written.0
}

/// The recordings of `graph`'s, as a reply's values.
pub(crate) fn recordings_values(graph: &Graph) -> Vec<u8> {
    let mut written = Written::default();
    for application in &graph.recordings {
        recording(&mut written, application.as_deref());
    }
    written.0
}

/// A sink or a source, as `protocol-native.c` writes it at version 35.
fn device(written: &mut Written, index: usize, node: &Node) {
    written.number(u32::try_from(index).expect("a few devices"));
    written.string(&node.name);
    written.string(&node.description);
    written.0.extend_from_slice(&[b'a', 3, 2, 0, 0, 0xbb, 0x80]);
    written.0.extend_from_slice(&[b'm', 2, 1, 2]);
    written.number(u32::MAX);
    written.volumes(&node.volumes);
    written.truth(node.muted);
    written.number(node.monitor_of.unwrap_or(u32::MAX));
    written.optional(None);
    written.usec();
    written.string("PipeWire");
    written.number(0);
    let mut properties = vec![("device.class", "sound")];
    if let Some(form_factor) = &node.form_factor {
        properties.push(("device.form_factor", form_factor));
    }
    written.properties(&properties);
    written.usec();
    written.0.push(b'V');
    written.0.extend_from_slice(&NORM.to_be_bytes());
    written.number(0);
    written.number(NORM + 1);
    written.number(0);
    let ports: Vec<&String> = node.port.iter().collect();
    written.number(u32::try_from(ports.len()).expect("a port"));
    for port in &ports {
        written.string(port);
        written.string("A port");
        written.number(100);
        written.number(2);
        written.optional(None);
        written.number(0);
    }
    written.optional(node.port.as_deref());
    written.0.extend_from_slice(&[b'B', 1, b'f', b'B', 1]);
    written.properties(&[]);
}

/// A source output, as `protocol-native.c` writes it at version 35.
fn recording(written: &mut Written, application: Option<&str>) {
    written.number(3);
    written.string("Recording");
    for index in [u32::MAX, 12, 0] {
        written.number(index);
    }
    written.0.extend_from_slice(&[b'a', 3, 1, 0, 0, 0xbb, 0x80]);
    written.0.extend_from_slice(&[b'm', 1, 0]);
    written.usec();
    written.usec();
    written.string("PipeWire");
    written.string("PipeWire");
    let mut properties = vec![("media.class", "Stream/Input/Audio")];
    if let Some(application) = application {
        properties.push(("application.id", application));
    }
    written.properties(&properties);
    written.truth(false);
    written.volumes(&[NORM]);
    for truth in [false, true, true] {
        written.truth(truth);
    }
    written.0.extend_from_slice(&[b'f', b'B', 1]);
    written.properties(&[]);
}

/// A tagstruct, written as `pulsecore/tagstruct.c` writes one.
#[derive(Debug, Default)]
struct Written(Vec<u8>);

impl Written {
    fn number(&mut self, value: u32) {
        self.0.push(b'L');
        self.0.extend_from_slice(&value.to_be_bytes());
    }

    fn string(&mut self, value: &str) {
        self.0.push(b't');
        self.0.extend_from_slice(value.as_bytes());
        self.0.push(0);
    }

    fn optional(&mut self, value: Option<&str>) {
        match value {
            Some(value) => self.string(value),
            None => self.0.push(b'N'),
        }
    }

    fn truth(&mut self, value: bool) {
        self.0.push(if value { b'1' } else { b'0' });
    }

    fn usec(&mut self) {
        self.0.push(b'U');
        self.0.extend_from_slice(&0_u64.to_be_bytes());
    }

    fn volumes(&mut self, value: &[u32]) {
        self.0.push(b'v');
        self.0
            .push(u8::try_from(value.len()).expect("a few channels"));
        for volume in value {
            self.0.extend_from_slice(&volume.to_be_bytes());
        }
    }

    fn properties(&mut self, value: &[(&str, &str)]) {
        self.0.push(b'P');
        for (key, text) in value {
            self.string(key);
            let length = u32::try_from(text.len() + 1).expect("a short value");
            self.number(length);
            self.0.push(b'x');
            self.0.extend_from_slice(&length.to_be_bytes());
            self.0.extend_from_slice(text.as_bytes());
            self.0.push(0);
        }
        self.0.push(b'N');
    }
}

/// A tagstruct read, at its offset: what a client sends.
struct Read<'a>(&'a [u8], usize);

impl Read<'_> {
    fn number(&mut self) -> u32 {
        assert_eq!(self.0[self.1], b'L', "a number");
        let word = u32::from_be_bytes(self.0[self.1 + 1..self.1 + 5].try_into().expect("a word"));
        self.1 += 5;
        word
    }

    fn string(&mut self) -> String {
        assert_eq!(self.0[self.1], b't', "a string");
        let rest = &self.0[self.1 + 1..];
        let end = rest.iter().position(|byte| *byte == 0).expect("its end");
        self.1 += end + 2;
        String::from_utf8(rest[..end].to_vec()).expect("UTF-8")
    }

    fn truth(&mut self) -> bool {
        self.1 += 1;
        self.0[self.1 - 1] == b'1'
    }

    fn volumes(&mut self) -> Vec<u32> {
        assert_eq!(self.0[self.1], b'v', "a volume per channel");
        let channels = usize::from(self.0[self.1 + 1]);
        let start = self.1 + 2;
        self.1 = start + 4 * channels;
        self.0[start..self.1]
            .chunks(4)
            .map(|word| u32::from_be_bytes(word.try_into().expect("a word")))
            .collect()
    }
}

/// The commands a client sent, `bytes`, each its number and its tag.
pub(crate) fn commands(bytes: &[u8]) -> Vec<(u32, u32)> {
    let mut held = bytes.to_vec();
    let mut commands = Vec::new();
    while let Some((command, tag, _)) = command_of(&mut held) {
        commands.push((command, tag));
    }
    commands
}
