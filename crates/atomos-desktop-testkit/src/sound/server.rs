// SPDX-License-Identifier: Apache-2.0

//! The person's sound server played on a socket of the test's own: a
//! `PulseAudio` server of the protocol's version 35 that holds a graph the
//! test lays out -- sinks, sources, their cards, the defaults and the
//! recordings, the desktop's fixture among them ([`Graph::of`]) -- and
//! answers a client as `pulsecore/protocol-native.c` and PipeWire 1.4's
//! `module-protocol-pulse` answer one: the authentication, the client's
//! name, the subscription, the server's information, the lists of sinks,
//! sources, cards, sink inputs and source outputs, and the volume, muting,
//! port and default requests, each change followed by an event. Unknown devices are refused with
//! `PA_ERR_NOENTITY`, as the server refuses them.
//!
//! The packets are written and read here, from the protocol's documentation
//! (`pulsecore/tagstruct.h`, `native-common.h`), by code of the test's own:
//! not `atomos-pulseaudio`'s, which the daemon reads them with, so that the
//! two are held to each other.
//!
//! The server's thread waits in a loop of atomos-event-loop's (decision
//! 0149) on its socket, its client's connection and a socket the test wakes
//! it on: each order the test gives is a byte there. Its socket's
//! connections are accepted as atomos-serving accepts them (decision 0381):
//! the socket held as a [`Polled`] of its [`Accepting`], whose pause after
//! a failure bounds the server's wait.
//!
//! One server for every reader of the sound the desktop's tests hold to one
//! another (the soundnames review, finding 6): the settings daemon's
//! tests, which the shell's window tests read the daemon's words from, the
//! Settings' window tests through their own connection, and the apps that
//! record.

use std::cell::Cell;
use std::collections::VecDeque;
use std::convert::Infallible;
use std::io::{Read as _, Write as _};
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::rc::Rc;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use atomos_event_loop::{EventLoop, Generic, Interest, PostAction, Readiness};
use atomos_serving::accepting::{Accepted, Accepting, Polled};

/// The norm, 100 percent: `PA_VOLUME_NORM`.
pub const NORM: u32 = 0x1_0000;

/// `PA_ERR_ACCESS`.
pub const ACCESS: u32 = 1;

/// `PA_ERR_NOENTITY`.
pub const NO_ENTITY: u32 = 5;

/// `PA_ERR_INVALID`: a command the server does not know.
pub const INVALID: u32 = 2;

/// `PA_ERR_PROTOCOL`: a command whose values break the protocol.
pub const PROTOCOL: u32 = 7;

/// A device of the graph.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Node {
    /// Its name.
    pub name: String,
    /// What a person is shown.
    pub description: String,
    /// Its volume per channel.
    pub volumes: Vec<u32>,
    /// Whether it is muted.
    pub muted: bool,
    /// Its active port, where it has one.
    pub port: Option<String>,
    /// Its ports.
    pub ports: Vec<Jack>,
    /// The index of its card, where it is on one.
    pub card: Option<u32>,
    /// Its `device.form_factor`, where it says one.
    pub form_factor: Option<String>,
    /// The sink it listens to, where it is a monitor.
    pub monitor_of: Option<u32>,
}

impl Node {
    /// A device of two channels at `percent` of the norm, unmuted, with its
    /// one port `port`.
    #[must_use]
    pub fn stereo(name: &str, description: &str, percent: u32, port: &str) -> Self {
        Self {
            name: name.to_owned(),
            description: description.to_owned(),
            volumes: vec![NORM * percent / 100; 2],
            muted: false,
            port: Some(port.to_owned()),
            ports: vec![Jack::new(port, "A port")],
            card: None,
            form_factor: None,
            monitor_of: None,
        }
    }
}

/// A port of a device: a connector of its card.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Jack {
    /// Its name.
    pub name: String,
    /// What a person is shown.
    pub description: String,
    /// Whether something is plugged into it, as the protocol says it:
    /// `PA_PORT_AVAILABLE_UNKNOWN` 0, `_NO` 1, `_YES` 2.
    pub available: u32,
}

impl Jack {
    /// A port of `name`, described as `description`, something plugged
    /// into it.
    #[must_use]
    pub fn new(name: &str, description: &str) -> Self {
        Self {
            name: name.to_owned(),
            description: description.to_owned(),
            available: 2,
        }
    }
}

/// A card of the graph.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SoundCard {
    /// Its index, which its devices name.
    pub index: u32,
    /// Its `device.description`.
    pub description: String,
    /// Its `device.form_factor`, where it says one.
    pub form_factor: Option<String>,
    /// Its `device.bus_path`, where it says one.
    pub bus_path: Option<String>,
}

/// What the server holds, and how it behaves.
#[derive(Debug, Clone, Default)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each a way of a server's the tests choose on its own"
)]
pub struct Graph {
    /// Its sinks.
    pub outputs: Vec<Node>,
    /// Its sources.
    pub inputs: Vec<Node>,
    /// The default sink's name.
    pub output: Option<String>,
    /// The default source's name.
    pub input: Option<String>,
    /// Its cards.
    pub cards: Vec<SoundCard>,
    /// Its recordings, each by its `application.id` where it names one.
    pub recordings: Vec<Option<String>>,
    /// Each change request the server took, as `volume output <name>
    /// [...]`, `mute input <name> true`, `default output <name>`.
    pub changes: Vec<String>,
    /// Whether it refuses every change with `PA_ERR_NOENTITY`.
    pub refusing: bool,
    /// Whether it refuses the client (`PA_ERR_ACCESS`) as it
    /// authenticates.
    pub denying: bool,
    /// Whether it reads what it is sent and answers none of it: a server
    /// that hangs.
    pub silent: bool,
    /// Whether it sends packets that break the protocol to every request.
    pub garbling: bool,
    /// Whether it ends every session once its state was read: after the
    /// reading's last part, the list of recordings, it sends an event, and
    /// ends the session at the client's next request.
    pub ending: bool,
    /// Whether it sends its client events without end, as much as its
    /// client's socket takes.
    pub flooding: bool,
    /// Whether it reads nothing more of what its client sends, until the
    /// client hangs up.
    pub deaf: bool,
    /// Its sources described with bytes that are no UTF-8, listed after
    /// its inputs ([`super::unreadable`]): a test adds one and takes it
    /// away again at run time by [`Sound::change`].
    pub unreadable: Vec<Node>,
}

impl Graph {
    /// A laptop's: its speakers at 50 percent and its microphone at 80, each
    /// the default, the speakers' monitor among the sources, and nothing
    /// recording.
    #[must_use]
    pub fn laptop() -> Self {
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

    /// The desktop's fixture, `machine`, as the server holds it: its
    /// devices, their ports and cards, and its defaults, each monitor
    /// listening to the sink its name is the monitor of.
    #[must_use]
    pub fn of(machine: &super::Machine) -> Self {
        let node = |device: &atomos_pulseaudio::Device| Node {
            name: device.name.clone(),
            description: device.description.clone(),
            volumes: device.volumes.clone(),
            muted: device.muted,
            port: device.port.clone(),
            ports: device
                .ports
                .iter()
                .map(|port| Jack {
                    name: port.name.clone(),
                    description: port.description.clone(),
                    available: match port.available {
                        atomos_pulseaudio::Availability::Unknown => 0,
                        atomos_pulseaudio::Availability::No => 1,
                        atomos_pulseaudio::Availability::Yes => 2,
                    },
                })
                .collect(),
            card: device.card,
            form_factor: device.form_factor.clone(),
            monitor_of: device.monitor.then(|| {
                machine
                    .outputs
                    .iter()
                    .position(|sink| device.name == format!("{}.monitor", sink.name))
                    .and_then(|at| u32::try_from(at).ok())
                    .unwrap_or(u32::MAX)
            }),
        };
        Self {
            outputs: machine.outputs.iter().map(node).collect(),
            inputs: machine.inputs.iter().map(node).collect(),
            output: machine.defaults.output.clone(),
            input: machine.defaults.input.clone(),
            cards: machine
                .cards
                .iter()
                .map(|card| SoundCard {
                    index: card.index,
                    description: card.description.clone(),
                    form_factor: card.form_factor.clone(),
                    bus_path: card.bus_path.clone(),
                })
                .collect(),
            ..Self::default()
        }
    }

    /// The device of a direction, `true` for the inputs, named `name`, to
    /// be changed: `PA_ERR_NOENTITY` where it has none, or refuses every
    /// change.
    fn named(&mut self, input: bool, name: &str) -> Result<&mut Node, u32> {
        let refusing = self.refusing;
        self.listed(input)
            .iter_mut()
            .find(|node| node.name == name && !refusing)
            .ok_or(NO_ENTITY)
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
pub struct Sound {
    /// What it holds.
    graph: Arc<Mutex<Graph>>,
    /// The orders waiting.
    orders: Arc<Mutex<VecDeque<Order>>>,
    /// The test's end of the wake.
    wake: UnixStream,
    /// How many clients it has had.
    clients: Arc<Mutex<usize>>,
    /// Whether a client is connected now, and its change.
    connected: Arc<(Mutex<bool>, Condvar)>,
    /// The server's thread, until it stops.
    thread: Option<JoinHandle<()>>,
}

impl std::fmt::Debug for Sound {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Sound")
            .field("clients", &self.clients())
            .finish_non_exhaustive()
    }
}

impl Sound {
    /// The server, holding `graph`, listening at `place` once this returns.
    ///
    /// # Errors
    ///
    /// Where its directory cannot be made, its socket not bound there or
    /// not made not to wait, its wake not made, or its accepting not held
    /// in a loop of its own.
    pub fn start(place: &Path, graph: Graph) -> Result<Self, std::io::Error> {
        place.parent().map(std::fs::create_dir_all).transpose()?;
        let listener = UnixListener::bind(place)?;
        // Accepting asks without waiting: its maker makes the socket so.
        listener.set_nonblocking(true)?;
        let graph = Arc::new(Mutex::new(graph));
        let orders = Arc::new(Mutex::new(VecDeque::new()));
        let clients = Arc::new(Mutex::new(0));
        let connected = Arc::new((Mutex::new(false), Condvar::new()));
        let (wake, woken) = UnixStream::pair()?;
        // The accepting's loop is the server thread's own, made there: what
        // made it, or why it could not be, told back before this returns.
        let (made, told) = std::sync::mpsc::channel();
        let thread = {
            let shared = Shared {
                graph: Arc::clone(&graph),
                orders: Arc::clone(&orders),
                clients: Arc::clone(&clients),
                connected: Arc::clone(&connected),
            };
            let place = place.to_owned();
            std::thread::spawn(move || {
                // One client a turn: a client that comes takes the last's
                // place once the last's turn is done (`serve`).
                let accepting = Accepting::new(listener, &place.to_string_lossy()).at_once(1);
                match Polled::new(accepting) {
                    Ok(mut polled) => {
                        let _ = made.send(Ok(()));
                        serve(&mut polled, &place, &woken, &shared);
                    }
                    Err(error) => {
                        let _ = std::fs::remove_file(&place);
                        let _ = made.send(Err(std::io::Error::other(error)));
                    }
                }
            })
        };
        if let Err(error) = told
            .recv()
            .unwrap_or_else(|_| Err(std::io::Error::other("the server's thread ended")))
        {
            let _ = thread.join();
            return Err(error);
        }
        Ok(Self {
            graph,
            orders,
            wake,
            clients,
            connected,
            thread: Some(thread),
        })
    }

    /// Has the server do `order`.
    fn order(&self, order: Order) {
        held(&self.orders).push_back(order);
        let _ = (&self.wake).write_all(&[1]);
    }

    /// `change` made to the graph, and the client told.
    pub fn change(&self, change: impl FnOnce(&mut Graph)) {
        change(&mut held(&self.graph));
        self.order(Order::Event);
    }

    /// The client's connection ended, as a restarted server ends it.
    pub fn end(&self) {
        self.order(Order::End);
    }

    /// How many clients it has had.
    #[must_use]
    pub fn clients(&self) -> usize {
        *held(&self.clients)
    }

    /// Whether a client is connected now: the last client's connection not
    /// ended by it or by the server.
    #[must_use]
    pub fn connected(&self) -> bool {
        *held(&self.connected.0)
    }

    /// Whether no client is connected within `within`: the last let go,
    /// as the server's thread sees it.
    #[must_use]
    pub fn let_go(&self, within: Duration) -> bool {
        let (state, changed) = &*self.connected;
        let (connected, _) = changed
            .wait_timeout_while(held(state), within, |connected| *connected)
            .unwrap_or_else(PoisonError::into_inner);
        !*connected
    }

    /// The changes the server took, in order.
    #[must_use]
    pub fn changes(&self) -> Vec<String> {
        held(&self.graph).changes.clone()
    }
}

impl Drop for Sound {
    fn drop(&mut self) {
        self.order(Order::Stop);
        let _ = self.thread.take().map(JoinHandle::join);
    }
}

/// What the server's thread shares with the test.
struct Shared {
    /// What it holds.
    graph: Arc<Mutex<Graph>>,
    /// The orders waiting.
    orders: Arc<Mutex<VecDeque<Order>>>,
    /// How many clients it has had.
    clients: Arc<Mutex<usize>>,
    /// Whether a client is connected now, and its change.
    connected: Arc<(Mutex<bool>, Condvar)>,
}

/// The server's loop, its socket's connections taken from `polled`.
fn serve(polled: &mut Polled<UnixListener>, place: &Path, woken: &UnixStream, shared: &Shared) {
    let Shared {
        graph,
        orders,
        clients,
        connected,
    } = shared;
    let mut client: Option<(UnixStream, Vec<u8>)> = None;
    // Whether the client read the state whole: an ending server ends the
    // session at its next request.
    let mut read_once = false;
    // A flood of events, a few thousand bytes of them.
    let flood: Vec<u8> = std::iter::repeat_with(event).take(128).flatten().collect();
    // A wait that fails ends the server: its client then finds it gone.
    while let Some(Ready {
        reading,
        waking,
        writable,
        hung,
        flooding,
        deaf,
    }) = {
        // Said before each wait: the client as the last turn left it.
        *held(&connected.0) = client.is_some();
        connected.1.notify_all();
        waited(
            polled,
            woken,
            client.as_ref().map(|(stream, _)| stream),
            graph,
        )
    } {
        if waking {
            let mut byte = [0];
            let _ = (&*woken).read(&mut byte);
            let given: Vec<Order> = held(orders).drain(..).collect();
            for order in given {
                match order {
                    Order::Event => {
                        if let Some((stream, _)) = &mut client {
                            let _ = stream.write_all(&event());
                        }
                    }
                    Order::End => client = None,
                    Order::Stop => {
                        let _ = std::fs::remove_file(place);
                        return;
                    }
                }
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
            && let Some((stream, pending)) = &mut client
        {
            let mut chunk = [0; 4096];
            match stream.read(&mut chunk) {
                Ok(0) | Err(_) => client = None,
                Ok(count) => {
                    pending.extend_from_slice(chunk.get(..count).unwrap_or_default());
                    let ending = held(graph).ending;
                    let mut answers = Vec::new();
                    let mut whole = false;
                    while let Some((command, tag, values)) = command_of(pending) {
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
        // the socket takes it, never waiting. What the socket brought is
        // taken after every wait, ready or not, so that a pause's end is
        // seen; one connection a turn at the most (`Sound::start`). A look
        // that fails ends the server, as a wait that fails does.
        let Ok(taken) = polled.taken() else {
            return;
        };
        for accepted in taken {
            // A failure waits out its pause, which bounds the next wait; a
            // socket shut accepts no client any more. The test sees either
            // by its client that comes to nothing.
            if let Accepted::Connection(stream) = accepted {
                *held(clients) += 1;
                let _ = stream.set_nonblocking(flooding);
                client = Some((stream, Vec::new()));
                read_once = false;
            }
        }
    }
}

/// What the server's wait found ready, and how the server behaves now.
#[expect(
    clippy::struct_excessive_bools,
    reason = "each a socket's readiness, or a way of the server's"
)]
struct Ready {
    /// The client sent something, or hung up.
    reading: bool,
    /// The test gave an order.
    waking: bool,
    /// The client's socket takes more.
    writable: bool,
    /// The client hung up.
    hung: bool,
    /// The server floods its client.
    flooding: bool,
    /// The server reads nothing of its client.
    deaf: bool,
}

/// The server's wait, in a loop of its own, on `polled`, `woken` and its
/// `client`'s connection, as `graph` has it behave, at most what is left
/// of a pause of `polled`'s; none where the wait fails.
fn waited(
    polled: &Polled<UnixListener>,
    woken: &UnixStream,
    client: Option<&UnixStream>,
    graph: &Mutex<Graph>,
) -> Option<Ready> {
    let (flooding, deaf) = {
        let graph = held(graph);
        (graph.flooding, graph.deaf)
    };
    let mut looked = EventLoop::<()>::new().ok()?;
    let woke = watched(&looked, woken, Interest::READ)?;
    // The accepting's own loop is ready to read while a connection waits.
    watched(&looked, polled, Interest::READ)?;
    let interest = if flooding {
        Interest::BOTH
    } else if deaf {
        Interest::HANG_UP
    } else {
        Interest::READ
    };
    let sent = match client {
        Some(stream) => watched(&looked, stream, interest)?,
        None => Rc::default(),
    };
    looked.dispatch(polled.left(Instant::now()), &mut ()).ok()?;
    let sent = sent.get();
    Some(Ready {
        reading: sent.readable || sent.hung_up,
        waking: woke.get().readable,
        writable: sent.writable,
        hung: sent.hung_up,
        flooding,
        deaf,
    })
}

/// `descriptor` watched in `looked` for `interest`: what it was found
/// ready for, once the loop dispatched; none where it cannot be watched.
fn watched(
    looked: &EventLoop<()>,
    descriptor: &impl AsFd,
    interest: Interest,
) -> Option<Rc<Cell<Readiness>>> {
    let found = Rc::new(Cell::new(Readiness::EMPTY));
    let told = Rc::clone(&found);
    let source: Generic<OwnedFd, Infallible> =
        Generic::with_interest(descriptor.as_fd().try_clone_to_owned().ok()?, interest);
    looked
        .handle()
        .insert_source(source, move |readiness, (): &mut ()| {
            told.set(readiness);
            Ok(PostAction::Continue)
        })
        .ok()?;
    Some(found)
}

/// The next whole command in `pending`, taken out of it: its number, its tag
/// and the values after them.
fn command_of(pending: &mut Vec<u8>) -> Option<(u32, u32, Vec<u8>)> {
    let length = usize::try_from(u32::from_be_bytes(pending.get(..4)?.try_into().ok()?)).ok()?;
    let end = 20 + length;
    let payload = pending.get(20..end)?.to_vec();
    pending.drain(..end);
    let mut read = Read(&payload, 0);
    let command = read.number()?;
    let tag = read.number()?;
    let values = payload.get(read.1..).unwrap_or_default().to_vec();
    Some((command, tag, values))
}

/// What the server answers the command `command` tagged `tag`, with
/// `values`.
fn answered(command: u32, tag: u32, values: &[u8], graph: &Mutex<Graph>) -> Vec<u8> {
    let mut graph = held(graph);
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
    match replied(command, values, &mut graph) {
        Ok(reply) => {
            let mut answer = packet(2, tag, &reply.0);
            // A change taken is told, as the server tells every client
            // subscribed.
            if matches!(command, 36 | 38 | 39 | 40 | 44 | 45 | 96 | 97) {
                answer.extend(event());
            }
            answer
        }
        Err(code) => failed(tag, code),
    }
}

/// The reply's values to the command `command` with `values`, `graph`
/// changed as it asks; the error's number where the server refuses it.
fn replied(command: u32, values: &[u8], graph: &mut Graph) -> Result<Written, u32> {
    let mut read = Read(values, 0);
    let mut reply = Written::default();
    match command {
        // AUTH: the server's version, its shared-memory flags clear.
        8 if graph.denying => return Err(ACCESS),
        8 => reply.number(35),
        // SET_CLIENT_NAME: the client's index.
        9 => reply.number(12),
        // SUBSCRIBE; GET_SINK_INPUT_INFO_LIST: nothing plays.
        35 | 30 => {}
        // GET_SERVER_INFO.
        20 => server(&mut reply, graph),
        // GET_SINK_INFO_LIST, GET_SOURCE_INFO_LIST.
        22 | 24 => {
            for (index, node) in graph.listed(command == 24).iter().enumerate() {
                device(&mut reply, index, node);
            }
            if command == 24 {
                super::unreadable::listed(&mut reply, graph);
            }
        }
        // GET_SOURCE_OUTPUT_INFO_LIST.
        32 => {
            for application in &graph.recordings {
                recording(&mut reply, application.as_deref());
            }
        }
        // GET_CARD_INFO_LIST.
        89 => {
            for card in &graph.cards {
                sound_card(&mut reply, card);
            }
        }
        // SET_SINK_PORT, SET_SOURCE_PORT: the device by its name, the index
        // invalid, and the port's name.
        96 | 97 => {
            read.number().ok_or(PROTOCOL)?;
            let name = read.string().ok_or(PROTOCOL)?;
            let port = read.string().ok_or(PROTOCOL)?;
            let input = command == 97;
            let side = if input { "input" } else { "output" };
            graph.named(input, &name)?.port = Some(port.clone());
            graph.changes.push(format!("port {side} {name} {port}"));
        }
        // SET_SINK_VOLUME, SET_SOURCE_VOLUME, SET_SINK_MUTE,
        // SET_SOURCE_MUTE: the device by its name, the index invalid.
        36 | 38 | 39 | 40 => {
            read.number().ok_or(PROTOCOL)?;
            let name = read.string().ok_or(PROTOCOL)?;
            let input = command == 38 || command == 40;
            let side = if input { "input" } else { "output" };
            let node = graph.named(input, &name)?;
            let said = if command <= 38 {
                let volumes = read.volumes().ok_or(PROTOCOL)?;
                node.volumes.clone_from(&volumes);
                format!("volume {side} {name} {volumes:?}")
            } else {
                let muted = read.truth();
                node.muted = muted;
                format!("mute {side} {name} {muted}")
            };
            graph.changes.push(said);
        }
        // SET_DEFAULT_SINK, SET_DEFAULT_SOURCE.
        44 | 45 => {
            let name = read.string().ok_or(PROTOCOL)?;
            if graph.refusing {
                return Err(NO_ENTITY);
            }
            let side = if command == 45 { "input" } else { "output" };
            graph.changes.push(format!("default {side} {name}"));
            if command == 45 {
                graph.input = Some(name);
            } else {
                graph.output = Some(name);
            }
        }
        _ => return Err(INVALID),
    }
    Ok(reply)
}

/// A packet of the command `command` tagged `tag`, with `values`.
fn packet(command: u32, tag: u32, values: &[u8]) -> Vec<u8> {
    let mut payload = Written::default();
    payload.number(command);
    payload.number(tag);
    payload.0.extend_from_slice(values);
    let length = u32::try_from(payload.0.len()).unwrap_or(u32::MAX);
    let mut bytes: Vec<u8> = [length, u32::MAX, 0, 0, 0]
        .iter()
        .flat_map(|word| word.to_be_bytes())
        .collect();
    bytes.extend(payload.0);
    bytes
}

/// The error `code` answering the command tagged `tag`.
#[must_use]
pub fn failed(tag: u32, code: u32) -> Vec<u8> {
    let mut values = Written::default();
    values.number(code);
    packet(0, tag, &values.0)
}

/// An event: a sink changed (`SUBSCRIBE_EVENT`, its tag invalid).
#[must_use]
pub fn event() -> Vec<u8> {
    let mut values = Written::default();
    values.number(0x10);
    values.number(0);
    packet(66, u32::MAX, &values.0)
}

/// The reply tagged `tag` with `values`.
#[must_use]
pub fn reply(tag: u32, values: &[u8]) -> Vec<u8> {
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
#[must_use]
pub fn server_values(graph: &Graph) -> Vec<u8> {
    let mut written = Written::default();
    server(&mut written, graph);
    written.0
}

/// The devices of a direction of `graph`'s, `true` for the inputs, as a
/// reply's values.
#[must_use]
pub fn devices_values(graph: &mut Graph, input: bool) -> Vec<u8> {
    let mut written = Written::default();
    for (index, node) in graph.listed(input).iter().enumerate() {
        device(&mut written, index, node);
    }
    if input {
        super::unreadable::listed(&mut written, graph);
    }
    written.0
}

/// The cards of `graph`'s, as a reply's values.
#[must_use]
pub fn cards_values(graph: &Graph) -> Vec<u8> {
    let mut written = Written::default();
    for card in &graph.cards {
        sound_card(&mut written, card);
    }
    written.0
}

/// A card, as `protocol-native.c` writes it at version 35: one profile,
/// active, and no ports of its own.
fn sound_card(written: &mut Written, card: &SoundCard) {
    written.number(card.index);
    written.string(&format!("card{}", card.index));
    written.number(u32::MAX);
    written.string("PipeWire");
    written.number(1);
    written.string("output:analog-stereo");
    written.string("Analog Stereo Output");
    written.number(1);
    written.number(0);
    written.number(6500);
    written.number(1);
    written.string("output:analog-stereo");
    let mut properties = vec![("device.description", card.description.as_str())];
    if let Some(form_factor) = &card.form_factor {
        properties.push(("device.form_factor", form_factor));
    }
    properties.extend(
        card.bus_path
            .as_deref()
            .map(|place| ("device.bus_path", place)),
    );
    written.properties(&properties);
    written.number(0);
}

/// The recordings of `graph`'s, as a reply's values.
#[must_use]
pub fn recordings_values(graph: &Graph) -> Vec<u8> {
    let mut written = Written::default();
    for application in &graph.recordings {
        recording(&mut written, application.as_deref());
    }
    written.0
}

/// A sink or a source, as `protocol-native.c` writes it at version 35.
fn device(written: &mut Written, index: usize, node: &Node) {
    described(written, index, node, node.description.as_bytes());
}

/// A sink or a source, as [`device`] writes it, described with the bytes
/// `description` in place of its own description's.
pub(super) fn described(written: &mut Written, index: usize, node: &Node, description: &[u8]) {
    written.number(u32::try_from(index).unwrap_or(u32::MAX));
    written.string(&node.name);
    written.bytes(description);
    // Its sample spec and channel map, of as many channels as it has
    // volumes: mono, or the front's left and right and on.
    let channels = u8::try_from(node.volumes.len()).unwrap_or(u8::MAX);
    written
        .0
        .extend_from_slice(&[b'a', 3, channels, 0, 0, 0xbb, 0x80, b'm', channels]);
    if channels == 1 {
        written.0.push(0);
    } else {
        written.0.extend(1..=channels);
    }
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
    written.number(node.card.unwrap_or(u32::MAX));
    written.number(u32::try_from(node.ports.len()).unwrap_or(u32::MAX));
    for jack in &node.ports {
        written.string(&jack.name);
        written.string(&jack.description);
        written.number(100);
        written.number(jack.available);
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
pub(super) struct Written(Vec<u8>);

impl Written {
    fn number(&mut self, value: u32) {
        self.0.push(b'L');
        self.0.extend_from_slice(&value.to_be_bytes());
    }

    fn string(&mut self, value: &str) {
        self.bytes(value.as_bytes());
    }

    /// A string of the bytes `value`, UTF-8 or not, as the server passes
    /// on what a program gave it.
    fn bytes(&mut self, value: &[u8]) {
        self.0.push(b't');
        self.0.extend_from_slice(value);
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
        self.0.push(u8::try_from(value.len()).unwrap_or(u8::MAX));
        for volume in value {
            self.0.extend_from_slice(&volume.to_be_bytes());
        }
    }

    fn properties(&mut self, value: &[(&str, &str)]) {
        self.0.push(b'P');
        for (key, text) in value {
            self.string(key);
            let length = u32::try_from(text.len() + 1).unwrap_or(u32::MAX);
            self.number(length);
            self.0.push(b'x');
            self.0.extend_from_slice(&length.to_be_bytes());
            self.0.extend_from_slice(text.as_bytes());
            self.0.push(0);
        }
        self.0.push(b'N');
    }
}

/// A tagstruct read, at its offset: what a client sends; none of a value
/// that is not there whole, or not of its type.
struct Read<'a>(&'a [u8], usize);

impl Read<'_> {
    /// The value after the type byte `kind`, `size` bytes of it.
    fn value(&mut self, kind: u8, size: usize) -> Option<&[u8]> {
        let start = self.1 + 1;
        let value = (self.0.get(self.1) == Some(&kind))
            .then(|| self.0.get(start..start + size))
            .flatten()?;
        self.1 = start + size;
        Some(value)
    }

    fn number(&mut self) -> Option<u32> {
        self.value(b'L', 4).map(word)
    }

    fn string(&mut self) -> Option<String> {
        let rest = self.0.get(self.1..)?.strip_prefix(b"t")?;
        let end = rest.iter().position(|byte| *byte == 0)?;
        let text = String::from_utf8_lossy(rest.get(..end)?).into_owned();
        self.1 += end + 2;
        Some(text)
    }

    fn truth(&mut self) -> bool {
        self.1 += 1;
        self.0.get(self.1 - 1) == Some(&b'1')
    }

    fn volumes(&mut self) -> Option<Vec<u32>> {
        let channels = usize::from(*self.value(b'v', 1)?.first()?);
        let start = self.1;
        self.1 = start + 4 * channels;
        Some(self.0.get(start..self.1)?.chunks(4).map(word).collect())
    }
}

/// A big-endian word of `bytes`; nought where they are not four.
fn word(bytes: &[u8]) -> u32 {
    <[u8; 4]>::try_from(bytes).map_or(0, u32::from_be_bytes)
}

/// `mutex` held, as a thread that panicked left it too.
fn held<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The commands a client sent, `bytes`, each its number and its tag.
#[must_use]
pub fn commands(bytes: &[u8]) -> Vec<(u32, u32)> {
    let mut pending = bytes.to_vec();
    let mut commands = Vec::new();
    while let Some((command, tag, _)) = command_of(&mut pending) {
        commands.push((command, tag));
    }
    commands
}

#[cfg(test)]
pub(crate) mod tests {
    use std::io::{Read as _, Write as _};
    use std::os::unix::net::UnixStream;

    use atomos_pulseaudio::{self as pulse, Availability, Direction, Packet, Request};

    use super::{Graph, INVALID, NO_ENTITY, PROTOCOL, Sound, cards_values, recordings_values};
    use crate::sound::{Machine, State, laptop_at};

    /// The next packet `stream` brings, read.
    pub(crate) fn next(stream: &mut UnixStream) -> Packet {
        let mut descriptor = [0; pulse::DESCRIPTOR];
        stream.read_exact(&mut descriptor).expect("a descriptor");
        let length = pulse::length(&descriptor).expect("a command's descriptor");
        let mut payload = vec![0; length];
        stream.read_exact(&mut payload).expect("its payload");
        pulse::read(&payload).expect("a packet")
    }

    /// The values of `packet` where it is the reply to the command tagged
    /// `tag`.
    fn reply_to(packet: Packet, tag: u32) -> Option<Vec<u8>> {
        match packet {
            Packet::Reply {
                tag: answered,
                values,
            } if answered == tag => Some(values),
            _ => None,
        }
    }

    /// The values of the reply to the command tagged `tag`, the next packet
    /// `stream` brings.
    pub(crate) fn replied(stream: &mut UnixStream, tag: u32) -> Vec<u8> {
        reply_to(next(stream), tag).expect("the reply to its command")
    }

    /// The server holding `machine`, and a client's connection to it.
    fn served(machine: &Machine) -> (atomos_testkit::shallow::Directory, Sound, UnixStream) {
        let directory = atomos_testkit::shallow::directory("sound-server").expect("a directory");
        let place = directory.path().join("pulse").join("native");
        let sound = Sound::start(&place, Graph::of(machine)).expect("the server");
        let stream = UnixStream::connect(&place).expect("the server");
        (directory, sound, stream)
    }

    #[test]
    fn the_fixture_is_served_as_the_protocol_s_reader_reads_it_back() {
        // Requirement: the soundnames review, finding 6: one server serves
        // the desktop's fixture to every reader of the sound. Technique:
        // round trip through the protocol. Oracle: the fixture itself, read
        // back by `atomos-pulseaudio`'s reader, the one the daemon and the
        // Settings read with.
        let mut machine = laptop_at(State::Muted);
        // A port something is plugged into, beside the fixture's unknown
        // and unplugged ones.
        machine
            .outputs
            .iter_mut()
            .flat_map(|device| device.ports.iter_mut())
            .filter(|port| port.available == Availability::Unknown)
            .take(1)
            .for_each(|port| port.available = Availability::Yes);
        // A device that says what it is built as, as a card does.
        machine
            .outputs
            .iter_mut()
            .take(1)
            .for_each(|speakers| speakers.form_factor = Some("internal".to_owned()));
        let (_directory, sound, mut stream) = served(&machine);
        let asked = [
            Request::Authenticate,
            Request::Server,
            Request::Devices(Direction::Output),
            Request::Devices(Direction::Input),
            Request::Cards,
            Request::Playbacks,
        ];
        for (tag, request) in (0..).zip(&asked) {
            stream
                .write_all(&pulse::packet(request, tag))
                .expect("asked");
        }
        assert_eq!(pulse::version(&replied(&mut stream, 0)).ok(), Some(35));
        assert_eq!(
            pulse::defaults(&replied(&mut stream, 1)).ok(),
            Some(machine.defaults.clone())
        );
        assert_eq!(
            pulse::devices(&replied(&mut stream, 2), Direction::Output).ok(),
            Some(machine.outputs.clone())
        );
        assert_eq!(
            pulse::devices(&replied(&mut stream, 3), Direction::Input).ok(),
            Some(machine.inputs.clone())
        );
        let said =
            |cards: &[pulse::cards::Card]| -> Vec<(u32, String, Option<String>, Option<String>)> {
                cards
                    .iter()
                    .map(|card| {
                        (
                            card.index,
                            card.description.clone(),
                            card.form_factor.clone(),
                            card.bus_path.clone(),
                        )
                    })
                    .collect()
            };
        let cards = replied(&mut stream, 4);
        assert_eq!(
            cards,
            cards_values(&Graph::of(&machine)),
            "a reply's values"
        );
        let cards = pulse::cards::cards(&cards).expect("its cards");
        assert_eq!(said(&cards), said(&machine.cards));
        assert_eq!(replied(&mut stream, 5), Vec::<u8>::new(), "nothing plays");
        assert!(format!("{sound:?}").contains("clients: 1"), "{sound:?}");
        assert!(sound.connected());
        drop(stream);
        assert!(sound.let_go(atomos_testkit::timeout::Timeout::Answer.duration()));
        // What records, as a reply's values: each recording by the
        // application it names, where it names one.
        let recording = Graph {
            recordings: vec![Some("de.ts13.atomos.SoundRecorder".to_owned()), None],
            ..Graph::default()
        };
        let streams =
            pulse::streams::streams(&recordings_values(&recording), true).expect("its recordings");
        assert_eq!(streams.len(), 2);
    }

    /// `request` tagged `tag` sent as the command `command`: its values
    /// another command's.
    fn sent_as(stream: &mut UnixStream, request: &Request, command: u32, tag: u32) {
        let mut packet = pulse::packet(request, tag);
        packet
            .get_mut(pulse::DESCRIPTOR + 1..pulse::DESCRIPTOR + 5)
            .expect("the command's word")
            .copy_from_slice(&command.to_be_bytes());
        stream.write_all(&packet).expect("asked");
    }

    #[test]
    fn a_change_is_taken_and_said_by_the_device_s_name() {
        // Requirement: the soundnames review, finding 6: the server the
        // readers are held to answers a change as the real one does.
        // Technique: a change of each kind the server takes by a device's
        // name -- a muting, a port and a default -- one told before any
        // client came, and one of a device it has not. Oracle: an event
        // after each change taken (`protocol-native.c`), `PA_ERR_NOENTITY`
        // (`pulse/def.h`), and the server's own record of the changes.
        let machine = laptop_at(State::Half);
        let directory = atomos_testkit::shallow::directory("sound-server").expect("a directory");
        let place = directory.path().join("native");
        let sound = Sound::start(&place, Graph::of(&machine)).expect("the server");
        // A change before any client came is told to none.
        sound.change(|_| {});
        let mut stream = UnixStream::connect(&place).expect("the server");
        let speakers = machine
            .outputs
            .first()
            .map(|device| device.name.clone())
            .expect("the speakers");
        let microphone = machine.defaults.input.clone().expect("the microphone");
        let changes = [
            Request::Mute(Direction::Output, speakers.clone(), true),
            Request::Port(
                Direction::Output,
                speakers.clone(),
                "analog-output-headphones".to_owned(),
            ),
            Request::Default(Direction::Input, microphone.clone()),
        ];
        for (tag, change) in (1..).zip(&changes) {
            stream
                .write_all(&pulse::packet(change, tag))
                .expect("asked");
            assert_eq!(replied(&mut stream, tag), Vec::<u8>::new());
            assert_eq!(next(&mut stream), Packet::Event);
        }
        stream
            .write_all(&pulse::packet(
                &Request::Port(Direction::Input, "gone".to_owned(), "a".to_owned()),
                4,
            ))
            .expect("asked");
        assert_eq!(
            next(&mut stream),
            Packet::Failed {
                tag: 4,
                code: NO_ENTITY
            }
        );
        assert_eq!(
            sound.changes(),
            [
                format!("mute output {speakers} true"),
                format!("port output {speakers} analog-output-headphones"),
                format!("default input {microphone}"),
            ]
        );
    }

    #[test]
    fn what_the_server_cannot_take_is_refused_by_the_protocol_s_error() {
        // Requirement: the soundnames review, finding 6: the server the
        // readers are held to refuses as the real one does. Technique: a
        // command it does not know, two whose values break the protocol --
        // a port asked with a card's values, a volume with a muting's --
        // and a default asked of a server that refuses every change.
        // Oracle: the protocol's error numbers (`pulse/def.h`): invalid,
        // protocol, no entity; nothing taken.
        let machine = laptop_at(State::Half);
        let (_directory, sound, mut stream) = served(&machine);
        let speakers = machine
            .outputs
            .first()
            .map(|device| device.name.clone())
            .expect("the speakers");
        stream
            .write_all(&pulse::packet(&Request::Profile(0, "off".to_owned()), 1))
            .expect("asked");
        let refused = next(&mut stream);
        assert_eq!(reply_to(refused.clone(), 1), None);
        assert_eq!(
            refused,
            Packet::Failed {
                tag: 1,
                code: INVALID
            }
        );
        // SET_SINK_PORT, SET_SINK_VOLUME.
        sent_as(&mut stream, &Request::Profile(0, String::new()), 96, 2);
        let muting = Request::Mute(Direction::Output, speakers.clone(), true);
        sent_as(&mut stream, &muting, 36, 3);
        for tag in [2, 3] {
            assert_eq!(
                next(&mut stream),
                Packet::Failed {
                    tag,
                    code: PROTOCOL
                }
            );
        }
        sound.change(|graph| graph.refusing = true);
        assert_eq!(next(&mut stream), Packet::Event);
        stream
            .write_all(&pulse::packet(
                &Request::Default(Direction::Output, speakers),
                4,
            ))
            .expect("asked");
        assert_eq!(
            next(&mut stream),
            Packet::Failed {
                tag: 4,
                code: NO_ENTITY
            }
        );
        assert_eq!(sound.changes(), Vec::<String>::new());
    }
}
