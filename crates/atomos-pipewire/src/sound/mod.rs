// SPDX-License-Identifier: Apache-2.0

//! The person's sound as PipeWire and its session manager say it, and
//! what a person changes of it (decision 0241, amended 2026-12-29): the
//! one model of it, which the settings daemon reads for the shell's volume
//! (the Settings' Sound page in 03-pipewirestream) -- without a socket
//! ([`Graph`]), and driven on a connection that never waits
//! ([`session::Session`]).
//!
//! **What it is made of.** Each sink and source is a node of the class
//! `Audio/Sink` or `Audio/Source` ([`Device`]); a sound card is a device of
//! the class `Audio/Device` ([`Card`]), its profiles and routes its
//! parameters, the route a node plays through the card's active one for
//! the node's own device of the profile (`card.profile.device`); what an
//! application plays or records is a node of the class
//! `Stream/Output/Audio` or `Stream/Input/Audio` ([`Stream`]); and the
//! defaults are the keys of the metadata object named `default`, which
//! WirePlumber keeps -- the effective one read (`default.audio.sink`), the
//! person's choice written (`default.configured.audio.sink`), each a JSON
//! object naming a node (`{"name": ...}`). Any client the daemon lets use
//! its `metadata` factory can make an object of that name, so the name
//! alone is no proof: only the policy's is read ([`POLICY_SOCKET`]). Nor
//! is a node's name: any client given the `adapter` factory makes a sink
//! of any name, so a default is taken only where it names a device the
//! policy hosts -- the one node of that name, made by the policy or the
//! daemon as the daemon says it ([`Defaults`]). This
//! is how PipeWire's own
//! `PulseAudio` server reads them (`module-protocol-pulse/collect.c`,
//! `manager.c`), so that a device's level, port and profile read here are
//! the ones every program shows.
//!
//! **Read whole, or not at all.** A parameter is read by enumerating it
//! anew whenever its object says it changed, and the values replace the
//! old ones only once a sync after the enumeration is done: a person is
//! never shown a card with half its routes. [`Graph::settled`] says when
//! everything asked is done.
//!
//! **What a person changes** ([`Change`]) is written as PipeWire's
//! `PulseAudio` server writes it (`pulse-server.c`): a device's volume and
//! muting through its card's active route, kept by the session manager as
//! the person's (`save`), or as the node's own volumes where it has no
//! card or route; a stream's on its node; a profile and a port as the
//! card's, kept; the default as the `default` metadata's configured key.
//! A volume is on the cubic scale every desktop shows ([`channels`]).

pub mod channels;
pub mod session;

use std::collections::BTreeMap;

use crate::param::{Availability, ParamId, Profile as ProfileParam, Props, Route};
use crate::pod::{Text, Value};
use crate::properties::Properties;
use crate::protocol::{self, DeviceInfo, Event, Interface, MetadataProperty, NodeInfo, Param};
use crate::registry::Global;
use channels::Position;

/// The metadata object's name the defaults are kept in.
pub const DEFAULT_METADATA: &str = "default";

/// The key of the effective default output, the session manager's.
pub const DEFAULT_SINK: &str = "default.audio.sink";

/// The key of the effective default input.
pub const DEFAULT_SOURCE: &str = "default.audio.source";

/// The key of the default output a person chose.
pub const CONFIGURED_SINK: &str = "default.configured.audio.sink";

/// The key of the default input a person chose.
pub const CONFIGURED_SOURCE: &str = "default.configured.audio.source";

/// The type of a default's value: SPA's JSON.
pub const JSON: &str = "Spa:String:JSON";

/// The socket the session's policy reaches the daemon through: PipeWire's
/// manager socket, whose clients `libpipewire-module-access` leaves
/// unrestricted, and the one WirePlumber 0.5 connects to first
/// (`remote.name`, `[pipewire-0-manager,pipewire-0]`), as a session policy
/// of atomos's own would. A `default` metadata object is read only where
/// the daemon itself made it -- its configuration's, which names no client
/// -- or where the client the daemon says made it (`client.id`, which
/// `module-metadata` writes over whatever the maker asked for) came
/// through this socket, as the daemon says of that client
/// (`pipewire.sec.socket`, which it sets as the client connects and no
/// client can change): an app given the `metadata` factory on
/// `pipewire-0` makes an object of that name in vain.
pub const POLICY_SOCKET: &str = "pipewire-0-manager";

/// The key a global made by a client names that client's global by,
/// written by the daemon.
const MAKER: &str = "client.id";

/// The key the daemon says a client's socket by, as it connected.
const SOCKET: &str = "pipewire.sec.socket";

/// The key of a global's serial, which the daemon gives each global as it
/// registers it, counting up, and never gives again -- where its number
/// (`client.id`) is given to the next client once one is gone.
const OBJECT_SERIAL: &str = "object.serial";

/// The serial of the global of `properties`, where it says one.
fn serial_of(properties: &Properties) -> Option<u64> {
    properties
        .get(OBJECT_SERIAL)
        .and_then(Text::to_str)
        .and_then(|serial| serial.parse().ok())
}

/// A client as the daemon says it: whether it came through
/// [`POLICY_SOCKET`], and its global's serial.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Client {
    /// Whether it came through [`POLICY_SOCKET`].
    policy: bool,
    /// Its global's serial.
    serial: Option<u64>,
}

/// `SPA_PARAM_INFO_READ`: a parameter that may be enumerated.
const INFO_READ: u32 = 1 << 1;

/// `SPA_PARAM_INFO_WRITE`: a parameter that may be set.
const INFO_WRITE: u32 = 1 << 2;

/// Whether a device plays or records.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Direction {
    /// A sink, what plays to one.
    Output,
    /// A source, what records from one.
    Input,
}

/// A port of a device: one of its card's routes a person may choose.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Port {
    /// The route's index on its card, what it is chosen by.
    pub index: i32,
    /// Its name (`analog-output-headphones`).
    pub name: String,
    /// What a person is shown.
    pub description: String,
    /// Whether something is plugged into it.
    pub available: Availability,
}

/// A sink or a source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Device {
    /// Its node's global.
    pub node: u32,
    /// Its name (`node.name`), which a default names it by.
    pub name: String,
    /// Whether the policy hosts it ([`Defaults`]): the one node of its
    /// name, made by the daemon or the policy -- the only kind a default
    /// names, and the only kind written as a person's choice of one.
    pub hosted: bool,
    /// What a person is shown (`node.description`, else `node.nick`, else
    /// its name).
    pub description: String,
    /// Each channel's volume on the cubic scale ([`channels::NORM`]).
    pub volumes: Vec<u32>,
    /// Each channel's position, in the order of its volumes.
    pub positions: Vec<Position>,
    /// Whether it is muted.
    pub muted: bool,
    /// Its card's global (`device.id`).
    pub card: Option<u32>,
    /// The device of its card's profile it is (`card.profile.device`).
    pub card_device: Option<i32>,
    /// Its ports: the routes of its card of its direction on the active
    /// profile and its device.
    pub ports: Vec<Port>,
    /// The name of its active port.
    pub port: Option<String>,
    /// The index of its active route, through which its volumes are set.
    pub route: Option<i32>,
    /// What it is built as (`device.form-factor`: `headphone`,
    /// `headset`, `speaker`), the node's or its card's.
    pub form_factor: Option<String>,
}

/// A profile of a card.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Profile {
    /// Its index, what it is chosen by.
    pub index: i32,
    /// Its name.
    pub name: String,
    /// What a person is shown.
    pub description: String,
    /// How many outputs it gives the card.
    pub outputs: u32,
    /// How many inputs it gives the card.
    pub inputs: u32,
    /// Its priority: the higher, the better.
    pub priority: i32,
    /// Whether it can be chosen: not where the hardware it needs is not
    /// there.
    pub available: bool,
}

/// A route of a card, and the profiles it is part of.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CardPort {
    /// Its name, which its device's port of the same name is.
    pub name: String,
    /// The names of the profiles it is part of.
    pub profiles: Vec<String>,
}

/// A sound card.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Card {
    /// Its device's global, which its nodes name.
    pub index: u32,
    /// Its name (`device.name`).
    pub name: String,
    /// Its profiles.
    pub profiles: Vec<Profile>,
    /// The name of its active profile.
    pub active: Option<String>,
    /// Its routes.
    pub ports: Vec<CardPort>,
}

/// What an application plays or records.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stream {
    /// Its node's global, by which its volume is set.
    pub index: u32,
    /// The global of the client that made it (`client.id`).
    pub client: Option<u32>,
    /// The application's name a person is shown (`application.name`), or
    /// the media's where it names none (`media.name`).
    pub name: Option<String>,
    /// Its media role (`media.role`): `Notification` and `event` for a
    /// sound of the desktop's.
    pub role: Option<String>,
    /// Its volume per channel, on the cubic scale.
    pub volumes: Vec<u32>,
    /// Each channel's position.
    pub positions: Vec<Position>,
    /// Whether it is muted.
    pub muted: bool,
    /// Whether its volume may be set: it has one and it is writable.
    pub settable: bool,
}

/// The defaults, by the names of their nodes: each only where it names a
/// device the policy hosts (REQ-PIPEWIRE-20) -- the one node of all that
/// bears the name, a sink or a source of its direction, made by the daemon
/// itself or by a client the daemon says came through [`POLICY_SOCKET`],
/// as the daemon named its maker when it registered it (`client.id`, which
/// the `adapter` factory writes over whatever the maker asked: an app's
/// node is the app's). A node an app made is never a default, whatever `node.name` it
/// took, and a name two nodes bear names none: the session manager follows
/// a default by its name alone.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Defaults {
    /// The default output.
    pub output: Option<String>,
    /// The default input.
    pub input: Option<String>,
}

/// The person's sound, whole.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Sound {
    /// The effective defaults, each where it names a device the policy
    /// hosts.
    pub defaults: Defaults,
    /// The sinks, by their nodes' globals.
    pub outputs: Vec<Device>,
    /// The sources.
    pub inputs: Vec<Device>,
    /// The cards.
    pub cards: Vec<Card>,
    /// What plays.
    pub playbacks: Vec<Stream>,
    /// What records.
    pub recordings: Vec<Stream>,
}

impl Sound {
    /// The devices of `direction`.
    #[must_use]
    pub fn devices(&self, direction: Direction) -> &[Device] {
        match direction {
            Direction::Output => &self.outputs,
            Direction::Input => &self.inputs,
        }
    }

    /// The device of `direction` named `name`.
    #[must_use]
    pub fn named(&self, direction: Direction, name: &str) -> Option<&Device> {
        self.devices(direction)
            .iter()
            .find(|device| device.name == name)
    }

    /// The default device of `direction`, where the session names one it
    /// lists.
    #[must_use]
    pub fn chosen(&self, direction: Direction) -> Option<&Device> {
        let name = match direction {
            Direction::Output => self.defaults.output.as_deref(),
            Direction::Input => self.defaults.input.as_deref(),
        }?;
        self.named(direction, name)
    }

    /// The card of `device`.
    #[must_use]
    pub fn card(&self, device: &Device) -> Option<&Card> {
        let index = device.card?;
        self.cards.iter().find(|card| card.index == index)
    }

    /// The stream of `direction` whose node is `index`.
    #[must_use]
    pub fn stream(&self, direction: Direction, index: u32) -> Option<&Stream> {
        match direction {
            Direction::Output => &self.playbacks,
            Direction::Input => &self.recordings,
        }
        .iter()
        .find(|stream| stream.index == index)
    }
}

/// What a person changes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Change {
    /// A device's volumes, on the cubic scale.
    Volume(Direction, String, Vec<u32>),
    /// A device muted, or not.
    Mute(Direction, String, bool),
    /// The default of a direction, by a device's name.
    Default(Direction, String),
    /// A device's port, by its name.
    Port(Direction, String, String),
    /// A card's profile, by the card's global and the profile's name.
    Profile(u32, String),
    /// A stream's volumes, by its node's global.
    StreamVolume(Direction, u32, Vec<u32>),
    /// A stream muted, or not.
    StreamMute(Direction, u32, bool),
}

/// Why a change cannot be written.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    /// No device of the direction and the name.
    #[error("there is no device {0:?}")]
    NoDevice(String),
    /// No port of the name on the device.
    #[error("the device has no port {0:?}")]
    NoPort(String),
    /// No card of the global, or no profile of the name on it.
    #[error("there is no card {0} with a profile {1:?}")]
    NoProfile(u32, String),
    /// No stream of the node.
    #[error("there is no stream {0}")]
    NoStream(u32),
    /// No `default` metadata object, which the session manager makes.
    #[error("the session manager keeps no defaults")]
    NoDefaults,
    /// A device chosen as a default that the policy does not host: a node
    /// an app made, or one whose name another bears too ([`Defaults`]).
    #[error("the device {0:?} is no device the session's policy hosts")]
    NotHosted(String),
}

/// What a change is written as: a parameter set on an object, or a key of
/// the `default` metadata.
#[derive(Debug, Clone, PartialEq)]
pub enum Write {
    /// The parameter `id` of the node or device of the global `object` set
    /// to `value`.
    Param {
        /// The global.
        object: u32,
        /// The parameter (`enum spa_param_type`).
        id: u32,
        /// Its value.
        value: Value,
    },
    /// The key `key` of the core in the `default` metadata of the global
    /// `metadata` set to the JSON `value`.
    Default {
        /// The metadata object's global.
        metadata: u32,
        /// The key.
        key: &'static str,
        /// The value, `{"name": ...}`.
        value: Text,
    },
}

/// Who made a metadata object or a node, as the daemon says it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Maker {
    /// The daemon itself, of its configuration: the object names no
    /// client.
    Daemon,
    /// The client of the global `id` (`client.id`), the object's own
    /// global of the serial `serial`.
    Client {
        /// The client's global.
        id: u32,
        /// The object's serial.
        serial: Option<u64>,
    },
    /// A client the daemon names in no way read here, or one gone since:
    /// never trusted.
    Unread,
}

impl Maker {
    /// Who made the object of `properties`.
    fn of(properties: &Properties) -> Self {
        match properties.get(MAKER) {
            None => Self::Daemon,
            Some(id) => id
                .to_str()
                .and_then(|id| id.parse().ok())
                .map_or(Self::Unread, |id| Self::Client {
                    id,
                    serial: serial_of(properties),
                }),
        }
    }

    /// Whether its object is read, of `clients`, each by its global: the
    /// daemon's own, or one a client of [`POLICY_SOCKET`] made -- that
    /// client registered before it, by their serials, so that an object a
    /// gone client left behind is never its number's next holder's. Where
    /// either serial is not said, nothing vouches for it.
    fn trusted(self, clients: &BTreeMap<u32, Client>) -> bool {
        match self {
            Self::Daemon => true,
            Self::Client { id, serial } => clients.get(&id).is_some_and(|client| {
                let before = client
                    .serial
                    .zip(serial)
                    .is_some_and(|(registered, made)| registered < made);
                client.policy && before
            }),
            Self::Unread => false,
        }
    }

    /// Whether it is the client of the global `id`.
    fn is(self, id: u32) -> bool {
        matches!(self, Self::Client { id: made_by, .. } if made_by == id)
    }
}

/// What the graph asks of the connection that feeds it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ask {
    /// The global bound, so that its information and its parameters come.
    Bind(u32),
    /// The parameter `id` of the bound object of the global `object`
    /// enumerated; [`Graph::enumerating`] is told its sequence.
    Enumerate {
        /// The global.
        object: u32,
        /// The parameter.
        id: u32,
    },
    /// The proxy of the global let go of: it is gone.
    Release(u32),
}

/// What a node is to the person.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Role {
    /// A sink, a source, or both (`Audio/Duplex`).
    Device {
        /// Whether it plays.
        output: bool,
        /// Whether it records.
        input: bool,
    },
    /// A stream that plays or records.
    Stream(Direction),
}

impl Role {
    /// The role of a node of the class `class`, where it has one.
    fn of(class: &[u8]) -> Option<Self> {
        Some(match class {
            b"Audio/Sink" => Self::Device {
                output: true,
                input: false,
            },
            b"Audio/Source" | b"Audio/Source/Virtual" => Self::Device {
                output: false,
                input: true,
            },
            b"Audio/Duplex" => Self::Device {
                output: true,
                input: true,
            },
            b"Stream/Output/Audio" => Self::Stream(Direction::Output),
            b"Stream/Input/Audio" => Self::Stream(Direction::Input),
            _ => return None,
        })
    }
}

/// An object of the graph: its properties as its information last said
/// them, what its parameters' flags were, and each parameter's values as
/// the last enumeration done read them.
#[derive(Debug, Clone, Default)]
struct Object {
    /// Its properties.
    properties: Properties,
    /// Whether its information came.
    informed: bool,
    /// Each parameter's flags as its information last said them.
    flags: BTreeMap<u32, u32>,
    /// Each parameter's values.
    params: BTreeMap<u32, Vec<Value>>,
}

impl Object {
    /// The property `key` as text, where it is one.
    fn text(&self, key: &str) -> Option<String> {
        self.properties
            .get(key)
            .and_then(Text::to_str)
            .map(str::to_owned)
    }

    /// The property `key` as a number, where it is one.
    fn number<T: std::str::FromStr>(&self, key: &str) -> Option<T> {
        self.text(key)?.parse().ok()
    }

    /// The values of the parameter `id`.
    fn values(&self, id: ParamId) -> &[Value] {
        self.params.get(&id.number()).map_or(&[], Vec::as_slice)
    }

    /// The parameter infos of an information event taken: each parameter
    /// whose flags changed -- its serial toggled, or seen first -- and
    /// that may be read, of those `wanted`.
    fn changed(&mut self, infos: &[protocol::ParamInfo], wanted: &[ParamId]) -> Vec<u32> {
        let mut changed = Vec::new();
        for info in infos {
            if !wanted.iter().any(|id| id.number() == info.id) {
                continue;
            }
            let before = self.flags.insert(info.id, info.flags);
            if before != Some(info.flags) {
                if info.flags & INFO_READ == 0 {
                    // No longer readable: what was read is not current.
                    self.params.remove(&info.id);
                } else {
                    changed.push(info.id);
                }
            }
        }
        changed
    }
}

/// An enumeration under way: what it is of, and the values come so far.
#[derive(Debug, Clone)]
struct Enumeration {
    /// The object's global.
    object: u32,
    /// The parameter.
    id: u32,
    /// The values come.
    values: Vec<Value>,
}

/// The most values one enumeration keeps: past it, what a device says of
/// one parameter is left out, so that no client of the daemon -- one that
/// exports a device of its own among them -- grows a reader's memory
/// without end. Far above what a card says: a card of ALSA's lists its
/// profiles and routes in tens.
pub const MOST_VALUES: usize = 1024;

/// The parameters of a node the graph reads.
const NODE_PARAMS: [ParamId; 1] = [ParamId::Props];

/// The parameters of a card the graph reads.
const CARD_PARAMS: [ParamId; 4] = [
    ParamId::EnumProfile,
    ParamId::Profile,
    ParamId::EnumRoute,
    ParamId::Route,
];

/// The person's sound, read from a connection's events.
#[derive(Debug, Clone, Default)]
pub struct Graph {
    /// The audio nodes, by their globals: what each is, who made it as the
    /// daemon said when it registered it, and the node -- its properties
    /// the global's until its information comes.
    nodes: BTreeMap<u32, (Role, Maker, Object)>,
    /// The cards, by their globals.
    cards: BTreeMap<u32, Object>,
    /// The `default` metadata object's global: the policy's or the
    /// daemon's own, the first of them, bound.
    metadata: Option<u32>,
    /// Every metadata object named `default`, by its global, with who made
    /// it as the daemon says it.
    named_default: BTreeMap<u32, Maker>,
    /// Every client, by its global: whether it came through
    /// [`POLICY_SOCKET`], and its serial, as the daemon says.
    clients: BTreeMap<u32, Client>,
    /// The keys of the `default` metadata about the core.
    defaults: BTreeMap<String, String>,
    /// Whether the registry was read whole.
    registered: bool,
    /// The enumerations under way, by the sequence their values carry.
    enumerations: BTreeMap<i32, Enumeration>,
    /// The syncs posted, by their sequences, each with the enumerations it
    /// ends.
    syncs: BTreeMap<i32, Vec<i32>>,
    /// The enumerations no sync was posted after yet.
    unsynced: Vec<i32>,
}

impl Graph {
    /// A graph of nothing, waiting for the registry.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The event `event` taken in: what it asks of the connection.
    pub fn take(&mut self, event: &Event) -> Vec<Ask> {
        match event {
            Event::Global(global) => {
                let Some(interface) = global.interface() else {
                    return Vec::new();
                };
                let class = global.properties.get("media.class").map(Text::as_bytes);
                let wanted = match interface {
                    Interface::Node => {
                        if let Some(role) = class.and_then(Role::of) {
                            let node = Object {
                                properties: global.properties.clone(),
                                ..Object::default()
                            };
                            let maker = self.maker_of(&global.properties);
                            self.nodes.insert(global.id, (role, maker, node));
                            true
                        } else {
                            false
                        }
                    }
                    Interface::Device if class == Some(b"Audio/Device".as_slice()) => {
                        self.cards.insert(global.id, Object::default());
                        true
                    }
                    Interface::Metadata | Interface::Client => return self.judged(global),
                    _ => false,
                };
                if wanted {
                    vec![Ask::Bind(global.id)]
                } else {
                    Vec::new()
                }
            }
            Event::GlobalRemove(id) => self.removed(*id),
            Event::NodeInfo(info) => self.node_info(info),
            Event::DeviceInfo(info) => self.device_info(info),
            Event::Param(param) => {
                self.param(param);
                Vec::new()
            }
            Event::MetadataProperty(property) => {
                self.metadata_property(property);
                Vec::new()
            }
            _ => Vec::new(),
        }
    }

    /// The registry read whole: its first sync's `Done` came.
    pub fn registered(&mut self) {
        self.registered = true;
        // A client an object of the registry names and the registry does
        // not hold is gone: what it made is never trusted, whichever
        // client is given its number next.
        let clients = &self.clients;
        let orphaned = |maker: &mut Maker| {
            if let Maker::Client { id, .. } = *maker
                && !clients.contains_key(&id)
            {
                *maker = Maker::Unread;
            }
        };
        self.nodes
            .values_mut()
            .for_each(|(_, maker, _)| orphaned(maker));
        self.named_default.values_mut().for_each(orphaned);
    }

    /// Who made the object of `properties`, as the daemon says it, judged
    /// as it comes: once the registry was read whole, a client the daemon
    /// told nothing of is gone -- the daemon tells of a client as it
    /// connects, before anything it makes -- and never trusted.
    fn maker_of(&self, properties: &Properties) -> Maker {
        match Maker::of(properties) {
            Maker::Client { id, .. } if self.registered && !self.clients.contains_key(&id) => {
                Maker::Unread
            }
            maker => maker,
        }
    }

    /// The enumeration of the parameter `id` of the global `object` posted
    /// under `sequence`, the sequence its values carry.
    pub fn enumerating(&mut self, sequence: i32, object: u32, id: u32) {
        self.enumerations.insert(
            sequence,
            Enumeration {
                object,
                id,
                values: Vec::new(),
            },
        );
        self.unsynced.push(sequence);
    }

    /// Whether enumerations were posted that no sync follows yet: the
    /// caller posts one and tells it ([`Graph::syncing`]).
    #[must_use]
    pub fn wants_sync(&self) -> bool {
        !self.unsynced.is_empty()
    }

    /// A sync posted under `sequence`, after every enumeration posted
    /// before it.
    pub fn syncing(&mut self, sequence: i32) {
        let ended = std::mem::take(&mut self.unsynced);
        self.syncs.insert(sequence, ended);
    }

    /// The sync of `sequence` done: what every enumeration before it read
    /// replaces what its parameter held. Whether it was one of the graph's.
    pub fn synced(&mut self, sequence: i32) -> bool {
        let Some(ended) = self.syncs.remove(&sequence) else {
            return false;
        };
        // An enumeration of an object gone ends with nothing to replace.
        let enumerations = &mut self.enumerations;
        for Enumeration { object, id, values } in ended
            .into_iter()
            .filter_map(|sequence| enumerations.remove(&sequence))
        {
            let target = self
                .nodes
                .get_mut(&object)
                .map(|(_, _, node)| node)
                .or_else(|| self.cards.get_mut(&object));
            if let Some(target) = target {
                target.params.insert(id, values);
            }
        }
        true
    }

    /// Whether everything asked is done: the registry read, every object
    /// bound informed, and no enumeration under way.
    #[must_use]
    pub fn settled(&self) -> bool {
        self.registered
            && self.enumerations.is_empty()
            && self.nodes.values().all(|(_, _, node)| node.informed)
            && self.cards.values().all(|card| card.informed)
    }

    /// The global of the `default` metadata object, where there is one.
    #[must_use]
    pub const fn metadata(&self) -> Option<u32> {
        self.metadata
    }

    /// The global `id` gone: forgotten, its proxy let go of -- and where
    /// it was the `default` metadata read, the next the policy or the
    /// daemon made bound in its place. Where it was a client, what it made
    /// and left behind (`object.linger`) is never trusted again: the daemon
    /// gives a gone client's number to the next client that comes, which
    /// vouches for nothing of the one before.
    fn removed(&mut self, id: u32) -> Vec<Ask> {
        if self.clients.remove(&id).is_some() {
            let orphaned = |maker: &mut Maker| {
                if maker.is(id) {
                    *maker = Maker::Unread;
                }
            };
            self.nodes
                .values_mut()
                .for_each(|(_, maker, _)| orphaned(maker));
            self.named_default.values_mut().for_each(orphaned);
        }
        self.named_default.remove(&id);
        let known = self.nodes.remove(&id).is_some()
            || self.cards.remove(&id).is_some()
            || self.metadata == Some(id);
        if self.metadata == Some(id) {
            self.metadata = None;
            self.defaults.clear();
        }
        // Its enumerations end at their sync, with nothing to replace.
        let mut asked = if known {
            vec![Ask::Release(id)]
        } else {
            Vec::new()
        };
        asked.extend(self.chosen());
        asked
    }

    /// A metadata object's or a client's global taken: an object named
    /// `default` kept with who made it, a client with whether it came
    /// through [`POLICY_SOCKET`], as the daemon says each; and the
    /// `default` metadata to read chosen anew.
    fn judged(&mut self, global: &Global) -> Vec<Ask> {
        let said = |key: &str, wanted: &str| {
            global
                .properties
                .get(key)
                .is_some_and(|value| value.as_bytes() == wanted.as_bytes())
        };
        match global.interface() {
            Some(Interface::Metadata) if said("metadata.name", DEFAULT_METADATA) => {
                let maker = self.maker_of(&global.properties);
                self.named_default.insert(global.id, maker);
            }
            Some(Interface::Client) => {
                self.clients.insert(
                    global.id,
                    Client {
                        policy: said(SOCKET, POLICY_SOCKET),
                        serial: serial_of(&global.properties),
                    },
                );
            }
            _ => return Vec::new(),
        }
        self.chosen()
    }

    /// The `default` metadata to read, where none is read yet: the first
    /// of those the daemon or the policy made ([`Maker::trusted`]), bound.
    /// A later one waits until the one read is gone; one of another client
    /// is never read.
    fn chosen(&mut self) -> Vec<Ask> {
        if self.metadata.is_some() {
            return Vec::new();
        }
        let clients = &self.clients;
        let Some(id) = self
            .named_default
            .iter()
            .find(|(_, maker)| maker.trusted(clients))
            .map(|(&id, _)| id)
        else {
            return Vec::new();
        };
        self.metadata = Some(id);
        self.defaults.clear();
        vec![Ask::Bind(id)]
    }

    /// A node's information taken: its properties, and each of its
    /// parameters that changed enumerated anew.
    fn node_info(&mut self, info: &NodeInfo) -> Vec<Ask> {
        let Some((_, _, node)) = self.nodes.get_mut(&info.id) else {
            return Vec::new();
        };
        node.informed = true;
        if let Some(properties) = &info.properties {
            node.properties = properties.clone();
        }
        let changed = info
            .params
            .as_deref()
            .map_or_else(Vec::new, |infos| node.changed(infos, &NODE_PARAMS));
        changed
            .into_iter()
            .map(|id| Ask::Enumerate {
                object: info.id,
                id,
            })
            .collect()
    }

    /// A card's information taken, as a node's.
    fn device_info(&mut self, info: &DeviceInfo) -> Vec<Ask> {
        let Some(card) = self.cards.get_mut(&info.id) else {
            return Vec::new();
        };
        card.informed = true;
        if let Some(properties) = &info.properties {
            card.properties = properties.clone();
        }
        let changed = info
            .params
            .as_deref()
            .map_or_else(Vec::new, |infos| card.changed(infos, &CARD_PARAMS));
        changed
            .into_iter()
            .map(|id| Ask::Enumerate {
                object: info.id,
                id,
            })
            .collect()
    }

    /// A parameter's value taken into the enumeration it answers.
    fn param(&mut self, param: &Param) {
        if let Some(enumeration) = self.enumerations.get_mut(&param.sequence)
            && enumeration.object == param.object
            && enumeration.id == param.id
        {
            // A device says as many as it will; the graph keeps the
            // first [`MOST_VALUES`] (review finding 1).
            if enumeration.values.len() < MOST_VALUES {
                enumeration.values.push(param.param.clone());
            }
        }
    }

    /// A key of the `default` metadata taken: about the core alone, set or
    /// taken away; every key taken away where none is named.
    fn metadata_property(&mut self, property: &MetadataProperty) {
        if Some(property.object) != self.metadata || property.subject != protocol::CORE {
            return;
        }
        let Some(key) = &property.key else {
            self.defaults.clear();
            return;
        };
        let Some(key) = key.to_str() else {
            return;
        };
        match property.value.as_ref().and_then(Text::to_str) {
            Some(value) => {
                self.defaults.insert(key.to_owned(), value.to_owned());
            }
            None => {
                self.defaults.remove(key);
            }
        }
    }

    /// The node named in the JSON of the default `key`, where it names a
    /// device of `direction` the policy hosts ([`Defaults`]): the one node
    /// of all that bears the name, a sink or a source of `direction`, its
    /// maker the daemon or the policy ([`Maker::trusted`]).
    fn default_named(&self, key: &str, direction: Direction) -> Option<String> {
        let name = named(self.defaults.get(key)?)?;
        let (role, hosted) = self.bearer(&name)?;
        let plays = match (role, direction) {
            (Role::Device { output, .. }, Direction::Output) => output,
            (Role::Device { input, .. }, Direction::Input) => input,
            (Role::Stream(_), _) => false,
        };
        (plays && hosted).then_some(name)
    }

    /// The one node of all that bears the name `name`, where one alone
    /// does: what it is, and whether its maker is the daemon or the policy
    /// ([`Maker::trusted`]).
    fn bearer(&self, name: &str) -> Option<(Role, bool)> {
        let mut bearers = self.nodes.values().filter(|(_, _, node)| {
            node.properties
                .get("node.name")
                .is_some_and(|bears| bears.as_bytes() == name.as_bytes())
        });
        let (role, maker, _) = bearers.next()?;
        if bearers.next().is_some() {
            return None;
        }
        Some((*role, maker.trusted(&self.clients)))
    }

    /// The person's sound as read so far.
    #[must_use]
    pub fn sound(&self) -> Sound {
        let cards: Vec<Card> = self
            .cards
            .iter()
            .map(|(index, card)| card_of(*index, card))
            .collect();
        let mut sound = Sound {
            defaults: Defaults {
                output: self.default_named(DEFAULT_SINK, Direction::Output),
                input: self.default_named(DEFAULT_SOURCE, Direction::Input),
            },
            cards,
            ..Sound::default()
        };
        for (global, (role, _, node)) in &self.nodes {
            if !node.informed {
                continue;
            }
            match role {
                Role::Device { output, input } => {
                    for (plays, direction) in
                        [(*output, Direction::Output), (*input, Direction::Input)]
                    {
                        if plays {
                            let device = self.device_of(*global, node, direction);
                            match direction {
                                Direction::Output => sound.outputs.push(device),
                                Direction::Input => sound.inputs.push(device),
                            }
                        }
                    }
                }
                Role::Stream(direction) => {
                    let stream = stream_of(*global, node);
                    match direction {
                        Direction::Output => sound.playbacks.push(stream),
                        Direction::Input => sound.recordings.push(stream),
                    }
                }
            }
        }
        sound
    }

    /// The device of the node `node` of the global `global`, as it plays
    /// or records in `direction`.
    fn device_of(&self, global: u32, node: &Object, direction: Direction) -> Device {
        let name = node.text("node.name").unwrap_or_default();
        let hosted = self.bearer(&name).is_some_and(|(_, hosted)| hosted);
        let description = node
            .text("node.description")
            .or_else(|| node.text("node.nick"))
            .unwrap_or_else(|| name.clone());
        let card_global: Option<u32> = node.number("device.id");
        let card_device: Option<i32> = node.number("card.profile.device");
        let card = card_global.and_then(|index| self.cards.get(&index));
        let props = props_of(node);
        let (positions, mut volumes, mut muted) = levels(props.as_ref());
        let mut device = Device {
            node: global,
            name,
            hosted,
            description,
            volumes: Vec::new(),
            positions,
            muted: false,
            card: card.and(card_global),
            card_device,
            ports: Vec::new(),
            port: None,
            route: None,
            form_factor: node
                .text("device.form-factor")
                .or_else(|| card.and_then(|card| card.text("device.form-factor"))),
        };
        if let (Some(card), Some(card_device)) = (card, card_device) {
            let active_profile = card
                .values(ParamId::Profile)
                .iter()
                .find_map(|value| ProfileParam::of(value).ok())
                .map(|profile| profile.index);
            let wanted = match direction {
                Direction::Output => protocol::Direction::Output,
                Direction::Input => protocol::Direction::Input,
            };
            // The active route for this device, and its volumes, which
            // are the device's where it has them: a route without them
            // leaves the volumes to the node, as `pipewire-pulse` takes
            // only a route with them as the one the volumes go through.
            for route in card
                .values(ParamId::Route)
                .iter()
                .filter_map(|value| Route::of(value).ok())
                .filter(|route| route.device == Some(card_device))
            {
                device.port = route.name.as_ref().map(text_of);
                if let Some(props) = &route.props {
                    device.route = Some(route.index);
                    let (_, route_volumes, route_muted) = levels(Some(props));
                    if !route_volumes.is_empty() {
                        volumes = route_volumes;
                    }
                    muted = route_muted;
                }
            }
            device.ports = card
                .values(ParamId::EnumRoute)
                .iter()
                .filter_map(|value| Route::of(value).ok())
                .filter(|route| route.direction == wanted)
                .filter(|route| {
                    active_profile.is_some_and(|active| route.profiles.contains(&active))
                })
                .filter(|route| route.devices.contains(&card_device))
                .filter_map(|route| {
                    let name = text_of(route.name.as_ref()?);
                    Some(Port {
                        index: route.index,
                        description: route
                            .description
                            .as_ref()
                            .map_or_else(|| name.clone(), text_of),
                        name,
                        available: route.available,
                    })
                })
                .collect();
        }
        // Volumes for the channels the map says, as PipeWire's own
        // `PulseAudio` server cuts them (`collect.c`).
        if !device.positions.is_empty() {
            volumes.truncate(device.positions.len());
        }
        device.volumes = volumes;
        device.muted = muted;
        device
    }
}

/// The card of the global `index`, as its parameters read whole say it.
fn card_of(index: u32, card: &Object) -> Card {
    let profiles: Vec<(i32, Profile)> = card
        .values(ParamId::EnumProfile)
        .iter()
        .filter_map(|value| ProfileParam::of(value).ok())
        .filter_map(|profile| {
            let name = text_of(profile.name.as_ref()?);
            let count = |class: &[u8]| {
                profile
                    .classes
                    .iter()
                    .filter(|(named, _)| named.as_bytes() == class)
                    .map(|(_, count)| u32::try_from(*count).unwrap_or(0))
                    // Whatever a device says: a count past `u32` is the
                    // most, never an overflow (review finding 1).
                    .fold(0, u32::saturating_add)
            };
            Some((
                profile.index,
                Profile {
                    index: profile.index,
                    description: profile
                        .description
                        .as_ref()
                        .map_or_else(|| name.clone(), text_of),
                    name,
                    outputs: count(b"Audio/Sink"),
                    inputs: count(b"Audio/Source"),
                    priority: profile.priority.unwrap_or(0),
                    available: profile.available != Availability::No,
                },
            ))
        })
        .collect();
    let active = card
        .values(ParamId::Profile)
        .iter()
        .find_map(|value| ProfileParam::of(value).ok())
        .and_then(|active| {
            profiles
                .iter()
                .find(|(index, _)| *index == active.index)
                .map(|(_, profile)| profile.name.clone())
        });
    let ports = card
        .values(ParamId::EnumRoute)
        .iter()
        .filter_map(|value| Route::of(value).ok())
        .filter_map(|route| {
            Some(CardPort {
                name: text_of(route.name.as_ref()?),
                profiles: route
                    .profiles
                    .iter()
                    .filter_map(|index| {
                        profiles
                            .iter()
                            .find(|(profile, _)| profile == index)
                            .map(|(_, profile)| profile.name.clone())
                    })
                    .collect(),
            })
        })
        .collect();
    Card {
        index,
        name: card.text("device.name").unwrap_or_default(),
        profiles: profiles.into_iter().map(|(_, profile)| profile).collect(),
        active,
        ports,
    }
}

/// The stream of the node `node` of the global `index`.
fn stream_of(index: u32, node: &Object) -> Stream {
    let props = props_of(node);
    let (positions, volumes, muted) = levels(props.as_ref());
    let writable = node
        .flags
        .get(&ParamId::Props.number())
        .is_some_and(|flags| flags & INFO_WRITE != 0);
    Stream {
        index,
        client: node.number("client.id"),
        name: node
            .text("application.name")
            .or_else(|| node.text("media.name")),
        role: node.text("media.role"),
        settable: writable && !volumes.is_empty(),
        volumes,
        positions,
        muted,
    }
}

/// The node's volumes, as its last `Props` read says them.
fn props_of(node: &Object) -> Option<Props> {
    node.values(ParamId::Props)
        .iter()
        .find_map(|value| Props::of(value).ok())
}

/// The positions, the volumes on the cubic scale, and the muting of
/// `props`; none, none and not muted where there are none.
fn levels(props: Option<&Props>) -> (Vec<Position>, Vec<u32>, bool) {
    let Some(props) = props else {
        return (Vec::new(), Vec::new(), false);
    };
    let positions = props
        .channel_map
        .as_deref()
        .unwrap_or_default()
        .iter()
        .map(|position| Position(*position))
        .collect();
    let volumes = props
        .channel_volumes
        .as_deref()
        .unwrap_or_default()
        .iter()
        .map(|linear| channels::from_linear(*linear))
        .collect();
    (positions, volumes, props.mute.unwrap_or(false))
}

/// A text a person is shown: its bytes, anything that is no UTF-8 shown as
/// the replacement character.
fn text_of(text: &Text) -> String {
    String::from_utf8_lossy(text.as_bytes()).into_owned()
}

/// The node a default's JSON names (`{"name": ...}`), where it is such an
/// object.
fn named(json: &str) -> Option<String> {
    let value: atomos_json::Value = atomos_json::from_str(json).ok()?;
    let name = value.as_object()?.get("name")?.as_str()?;
    (!name.is_empty()).then(|| name.to_owned())
}

/// The JSON of a default naming the node `name`: what PipeWire's
/// `PulseAudio` server writes (`{ "name": "<name>" }`), written compact and
/// with the name escaped, which the session manager reads alike.
#[must_use]
pub fn naming(name: &str) -> String {
    atomos_json::json!({ "name": name }).to_string()
}

/// What `change` of `sound` is written as.
///
/// # Errors
///
/// [`Refusal`] where what it names is not there.
pub fn write(sound: &Sound, metadata: Option<u32>, change: &Change) -> Result<Vec<Write>, Refusal> {
    match change {
        Change::Volume(direction, name, volumes) => {
            let device = device(sound, *direction, name)?;
            Ok(vec![device_props(
                sound,
                device,
                &Props {
                    channel_volumes: Some(linear(volumes)),
                    ..Props::default()
                },
            )])
        }
        Change::Mute(direction, name, muted) => {
            let device = device(sound, *direction, name)?;
            Ok(vec![device_props(
                sound,
                device,
                &Props {
                    mute: Some(*muted),
                    ..Props::default()
                },
            )])
        }
        Change::Default(direction, name) => {
            if !device(sound, *direction, name)?.hosted {
                return Err(Refusal::NotHosted(name.clone()));
            }
            let metadata = metadata.ok_or(Refusal::NoDefaults)?;
            // JSON writes no byte of nought: a name's is escaped.
            let value = Text::new(naming(name)).map_err(|_| Refusal::NoDevice(name.clone()))?;
            Ok(vec![Write::Default {
                metadata,
                key: match direction {
                    Direction::Output => CONFIGURED_SINK,
                    Direction::Input => CONFIGURED_SOURCE,
                },
                value,
            }])
        }
        Change::Port(direction, name, port) => {
            let device = device(sound, *direction, name)?;
            let chosen = device
                .ports
                .iter()
                .find(|candidate| candidate.name == *port)
                .ok_or_else(|| Refusal::NoPort(port.clone()))?;
            match (device.card, device.card_device) {
                (Some(card), Some(card_device)) => Ok(vec![Write::Param {
                    object: card,
                    id: ParamId::Route.number(),
                    value: Route::switched(chosen.index, card_device, true),
                }]),
                _ => Err(Refusal::NoPort(port.clone())),
            }
        }
        Change::Profile(card, name) => {
            let profile = sound
                .cards
                .iter()
                .find(|candidate| candidate.index == *card)
                .and_then(|found| found.profiles.iter().find(|profile| profile.name == *name))
                .ok_or_else(|| Refusal::NoProfile(*card, name.clone()))?;
            Ok(vec![Write::Param {
                object: *card,
                id: ParamId::Profile.number(),
                value: ProfileParam::chosen(profile.index, true),
            }])
        }
        Change::StreamVolume(direction, index, volumes) => {
            sound
                .stream(*direction, *index)
                .ok_or(Refusal::NoStream(*index))?;
            Ok(vec![Write::Param {
                object: *index,
                id: ParamId::Props.number(),
                value: Props {
                    channel_volumes: Some(linear(volumes)),
                    ..Props::default()
                }
                .value(),
            }])
        }
        Change::StreamMute(direction, index, muted) => {
            sound
                .stream(*direction, *index)
                .ok_or(Refusal::NoStream(*index))?;
            Ok(vec![Write::Param {
                object: *index,
                id: ParamId::Props.number(),
                value: Props {
                    mute: Some(*muted),
                    ..Props::default()
                }
                .value(),
            }])
        }
    }
}

/// The device of `direction` named `name`.
fn device<'a>(sound: &'a Sound, direction: Direction, name: &str) -> Result<&'a Device, Refusal> {
    sound
        .named(direction, name)
        .ok_or_else(|| Refusal::NoDevice(name.to_owned()))
}

/// `props` written for `device`: through its card's active route, kept,
/// where it has one; else on its node.
fn device_props(sound: &Sound, device: &Device, props: &Props) -> Write {
    match (sound.card(device), device.card_device, device.route) {
        (Some(card), Some(card_device), Some(route)) => Write::Param {
            object: card.index,
            id: ParamId::Route.number(),
            value: Route::chosen(route, card_device, props, true),
        },
        _ => Write::Param {
            object: device.node,
            id: ParamId::Props.number(),
            value: props.value(),
        },
    }
}

/// Volumes of the cubic scale as linear factors.
fn linear(volumes: &[u32]) -> Vec<f32> {
    volumes
        .iter()
        .map(|volume| channels::to_linear(*volume))
        .collect()
}

#[cfg(test)]
mod tests;
