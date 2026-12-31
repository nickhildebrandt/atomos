// SPDX-License-Identifier: Apache-2.0

//! The methods a client sends and the events the daemon sends, of the
//! interfaces this client speaks -- the core, the registry, a client, a
//! node, a link, a port, a device, a factory and a metadata object -- each
//! as `doc/dox/internals/protocol.dox` documents it and `protocol-native.c`
//! writes and reads it (the metadata's, `module-metadata/protocol-native.c`).
//!
//! An event's fields are read in their order and each held to its type;
//! fields after those the interface's version defines are passed over, as
//! the daemon's own client library passes them over, so that a newer
//! daemon's longer event still reads. A field that is missing, or of
//! another type, is the daemon breaking the protocol.

use crate::client_node::{self, ClientNodeEvent};
use crate::message::{Footer, Message};
use crate::permissions::Permission;
use crate::pod::{Text, Value};
use crate::properties::{self, Properties};
use crate::registry::Global;

/// The version of the core this client speaks, which its `Hello` says:
/// `PW_VERSION_CORE`, as PipeWire's own client library says it.
pub const CORE_VERSION: i32 = 4;

/// The version of the registry and of every object this client binds or
/// makes but a client node ([`Interface::version`]): `PW_VERSION_REGISTRY`,
/// `PW_VERSION_CLIENT`, `PW_VERSION_NODE`, `PW_VERSION_LINK`,
/// `PW_VERSION_PORT`, `PW_VERSION_DEVICE`, `PW_VERSION_FACTORY` and
/// `PW_VERSION_METADATA`, 3 each.
pub const OBJECT_VERSION: i32 = 3;

/// The core's id, on both sides (`PW_ID_CORE`).
pub const CORE: u32 = 0;

/// The id of the client's own client object, on both sides
/// (`PW_ID_CLIENT`).
pub const CLIENT: u32 = 1;

/// Why a message is not the event of its object's interface.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// An opcode the interface defines no event for.
    #[error("the {interface} has no event {opcode}")]
    Opcode {
        /// The interface, its word.
        interface: &'static str,
        /// The opcode.
        opcode: u8,
    },
    /// An event whose fields are not of its shape.
    #[error("the {interface}'s event {event} is not of its shape")]
    Shape {
        /// The interface, its word.
        interface: &'static str,
        /// The event.
        event: &'static str,
    },
    /// An event's dictionary that is not one.
    #[error("the {interface}'s event {event} carries a dictionary that is not one")]
    Dictionary {
        /// The interface, its word.
        interface: &'static str,
        /// The event.
        event: &'static str,
        /// What broke it.
        #[source]
        source: properties::Error,
    },
    /// A state no version of the protocol defines.
    #[error("the {interface}'s state {state} is none the protocol defines")]
    State {
        /// The interface, its word.
        interface: &'static str,
        /// The state's number.
        state: i64,
    },
}

/// The interfaces of the daemon's objects this client knows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Interface {
    /// `PipeWire:Interface:Core`.
    Core,
    /// `PipeWire:Interface:Registry`.
    Registry,
    /// `PipeWire:Interface:Client`: a connection to the daemon.
    Client,
    /// `PipeWire:Interface:Node`: a processing element of the graph.
    Node,
    /// `PipeWire:Interface:Link`: a connection between two ports.
    Link,
    /// `PipeWire:Interface:Port`: a node's input or output.
    Port,
    /// `PipeWire:Interface:Device`: a device, which makes nodes and
    /// devices of its own -- a sound card, its profiles and its routes.
    Device,
    /// `PipeWire:Interface:Factory`: what objects are made by
    /// ([`CoreMethod::CreateObject`]).
    Factory,
    /// `PipeWire:Interface:Metadata`: keys and values about objects, as
    /// the default sink is said (`module-metadata`).
    Metadata,
    /// `PipeWire:Interface:ClientNode`: a node whose processing the
    /// client does ([`crate::client_node`]).
    ClientNode,
}

impl Interface {
    /// Every interface this client knows.
    pub const ALL: [Self; 10] = [
        Self::Core,
        Self::Registry,
        Self::Client,
        Self::Node,
        Self::Link,
        Self::Port,
        Self::Device,
        Self::Factory,
        Self::Metadata,
        Self::ClientNode,
    ];

    /// Its type, as the protocol names it.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Core => "PipeWire:Interface:Core",
            Self::Registry => "PipeWire:Interface:Registry",
            Self::Client => "PipeWire:Interface:Client",
            Self::Node => "PipeWire:Interface:Node",
            Self::Link => "PipeWire:Interface:Link",
            Self::Port => "PipeWire:Interface:Port",
            Self::Device => "PipeWire:Interface:Device",
            Self::Factory => "PipeWire:Interface:Factory",
            Self::Metadata => "PipeWire:Interface:Metadata",
            Self::ClientNode => "PipeWire:Interface:ClientNode",
        }
    }

    /// The version of the interface this client speaks, which a bind and
    /// a `CreateObject` name: [`OBJECT_VERSION`], but a client node's
    /// `PW_VERSION_CLIENT_NODE` ([`crate::client_node::VERSION`]).
    #[must_use]
    pub const fn version(self) -> i32 {
        match self {
            Self::ClientNode => crate::client_node::VERSION,
            _ => OBJECT_VERSION,
        }
    }

    /// The interface the protocol names `kind`, where this client knows it.
    #[must_use]
    pub fn of(kind: &Text) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|interface| interface.word().as_bytes() == kind.as_bytes())
    }
}

/// What the client sends the core (`PW_ID_CORE`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CoreMethod {
    /// `Core::Hello`: the first message, with the core's version.
    Hello,
    /// `Core::Sync`: asks for a `Done` with `sequence` once every message
    /// before it is done.
    Sync {
        /// What the `Done` names.
        sequence: i32,
    },
    /// `Core::Pong`: the answer to a `Ping`.
    Pong {
        /// The ping's object.
        id: u32,
        /// The ping's sequence.
        sequence: i32,
    },
    /// `Core::GetRegistry`: the registry, bound to the proxy `new_id`.
    GetRegistry {
        /// The proxy's id.
        new_id: u32,
    },
    /// `Core::CreateObject`: an object of `interface` made by the factory
    /// `factory` with `properties`, bound to the proxy `new_id`.
    CreateObject {
        /// The factory's name (`link-factory`, `spa-device-factory`).
        factory: Text,
        /// The interface of the object it makes.
        interface: Interface,
        /// What the factory is told.
        properties: Properties,
        /// The proxy's id.
        new_id: u32,
    },
    /// `Core::Destroy`: the proxy `id` let go of.
    Destroy {
        /// The proxy's id.
        id: u32,
    },
}

impl CoreMethod {
    /// The method as the message to the core with `sequence`.
    #[must_use]
    pub fn message(&self, sequence: u32) -> Message {
        let (opcode, fields) = match self {
            Self::Hello => (1, vec![Value::Int(CORE_VERSION)]),
            Self::Sync { sequence } => (2, vec![Value::Int(0), Value::Int(*sequence)]),
            Self::Pong { id, sequence } => (3, vec![integer(*id), Value::Int(*sequence)]),
            Self::GetRegistry { new_id } => (5, vec![Value::Int(OBJECT_VERSION), integer(*new_id)]),
            Self::CreateObject {
                factory,
                interface,
                properties,
                new_id,
            } => (
                6,
                vec![
                    Value::String(factory.clone()),
                    Value::String(Text::new(interface.word()).unwrap_or_default()),
                    Value::Int(interface.version()),
                    properties.value(),
                    integer(*new_id),
                ],
            ),
            Self::Destroy { id } => (7, vec![integer(*id)]),
        };
        message(CORE, opcode, sequence, fields)
    }
}

/// `Registry::Bind`: the global `global`, of `interface`, bound to the
/// proxy `new_id`.
#[must_use]
pub fn bind(
    registry: u32,
    sequence: u32,
    global: u32,
    interface: Interface,
    new_id: u32,
) -> Message {
    message(
        registry,
        1,
        sequence,
        vec![
            integer(global),
            Value::String(Text::new(interface.word()).unwrap_or_default()),
            Value::Int(interface.version()),
            integer(new_id),
        ],
    )
}

/// `Registry::Destroy`: the global `global` destroyed, where the client
/// may (`X` on it).
#[must_use]
pub fn destroy(registry: u32, sequence: u32, global: u32) -> Message {
    message(registry, 2, sequence, vec![integer(global)])
}

/// What the client sends a node or a device: the methods both have, of
/// the same opcodes and fields, and the node's command.
#[derive(Debug, Clone, PartialEq)]
pub enum ObjectMethod {
    /// `SubscribeParams`: each change of the parameters `ids` sent as
    /// their values, from now on.
    SubscribeParams(Vec<u32>),
    /// `EnumParams`: the values of the parameter `id`, at most `count`
    /// (none: all) from `index` on, those `filter` leaves where one is
    /// given, each as a `Param` event of `sequence`.
    EnumParams {
        /// What each `Param` event of the answer names.
        sequence: i32,
        /// The parameter (`enum spa_param_type`).
        id: u32,
        /// The first value.
        index: u32,
        /// How many: none, all.
        count: u32,
        /// A POD the values are filtered by, or none.
        filter: Option<Value>,
    },
    /// `SetParam`: the parameter `id` set to `param`.
    SetParam {
        /// The parameter (`enum spa_param_type`).
        id: u32,
        /// Its flags (`SPA_NODE_PARAM_FLAG_*`), none mostly.
        flags: u32,
        /// The value, an object of the parameter's type.
        param: Value,
    },
    /// `Node::SendCommand`: a command, an object of
    /// `SPA_TYPE_COMMAND_Node` ([`crate::param::NodeCommand`]). A device has
    /// no such method.
    SendCommand(Value),
}

impl ObjectMethod {
    /// The method as the message to the proxy `id` with `sequence`.
    #[must_use]
    pub fn message(&self, id: u32, sequence: u32) -> Message {
        let (opcode, fields) = match self {
            Self::SubscribeParams(ids) => {
                (1, vec![Value::Array(crate::pod::Elements::Id(ids.clone()))])
            }
            Self::EnumParams {
                sequence,
                id,
                index,
                count,
                filter,
            } => (
                2,
                vec![
                    Value::Int(*sequence),
                    Value::Id(*id),
                    integer(*index),
                    integer(*count),
                    filter.clone().unwrap_or(Value::None),
                ],
            ),
            Self::SetParam { id, flags, param } => {
                (3, vec![Value::Id(*id), integer(*flags), param.clone()])
            }
            Self::SendCommand(command) => (4, vec![command.clone()]),
        };
        message(id, opcode, sequence, fields)
    }
}

/// What the client sends a metadata object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MetadataMethod {
    /// `Metadata::SetProperty`: the key `key` of the object `subject` set
    /// to `value` of the type `kind`, or -- `value` none -- taken away.
    SetProperty {
        /// The global the key is said of.
        subject: u32,
        /// The key (`default.audio.sink`).
        key: Text,
        /// The value's type (`Spa:String:JSON`), where it is said.
        kind: Option<Text>,
        /// The value, or none to take the key away.
        value: Option<Text>,
    },
    /// `Metadata::Clear`: every key taken away.
    Clear,
}

impl MetadataMethod {
    /// The method as the message to the proxy `id` with `sequence`.
    #[must_use]
    pub fn message(&self, id: u32, sequence: u32) -> Message {
        let (opcode, fields) = match self {
            Self::SetProperty {
                subject,
                key,
                kind,
                value,
            } => (
                1,
                vec![
                    integer(*subject),
                    Value::String(key.clone()),
                    optional(kind.as_ref()),
                    optional(value.as_ref()),
                ],
            ),
            Self::Clear => (2, vec![Value::None]),
        };
        message(id, opcode, sequence, fields)
    }
}

/// `text` as a protocol's string, or none, which C reads as a null
/// pointer.
fn optional(text: Option<&Text>) -> Value {
    text.cloned().map_or(Value::None, Value::String)
}

/// What the client sends a client object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientMethod {
    /// `Client::UpdateProperties`: its properties, set.
    UpdateProperties(Properties),
    /// `Client::GetPermissions`: at most `count` entries of the client's
    /// permissions, from `index` on, as one `Permissions` event.
    GetPermissions {
        /// The first entry.
        index: u32,
        /// How many.
        count: u32,
    },
    /// `Client::UpdatePermissions`: the client's permissions, set.
    UpdatePermissions(Vec<Permission>),
}

impl ClientMethod {
    /// The method as the message to the client object `id` with
    /// `sequence`.
    #[must_use]
    pub fn message(&self, id: u32, sequence: u32) -> Message {
        let (opcode, fields) = match self {
            Self::UpdateProperties(properties) => (2, vec![properties.value()]),
            Self::GetPermissions { index, count } => (3, vec![integer(*index), integer(*count)]),
            Self::UpdatePermissions(permissions) => {
                let mut fields = Vec::with_capacity(1 + 2 * permissions.len());
                fields.push(count(permissions.len()));
                for permission in permissions {
                    fields.push(integer(permission.target.id()));
                    fields.push(integer(permission.permissions.bits()));
                }
                (4, fields)
            }
        };
        message(id, opcode, sequence, fields)
    }
}

/// A 32-bit word the protocol carries as an `Int`, as PipeWire's own
/// client writes ids and counts: the same bits.
pub(crate) const fn integer(word: u32) -> Value {
    Value::Int(word.cast_signed())
}

/// A count of a list's entries as the protocol carries it, an `Int`.
pub(crate) fn count(length: usize) -> Value {
    Value::Int(i32::try_from(length).unwrap_or(i32::MAX))
}

/// The message to `id` of `opcode`, its payload a struct of `fields`.
pub(crate) fn message(id: u32, opcode: u8, sequence: u32, fields: Vec<Value>) -> Message {
    Message {
        id,
        opcode,
        sequence,
        descriptors: 0,
        payload: Value::Struct(fields),
        footer: Footer::default(),
    }
}

/// `Core::Error`, and the error the daemon sends a resource: which object
/// failed, of which message, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    /// The proxy's id.
    pub id: u32,
    /// The sequence number of the message that failed, where it names one.
    pub sequence: i32,
    /// A negative error number, as `errno(3)` names it.
    pub result: i32,
    /// What the daemon says.
    pub message: Option<Text>,
}

impl std::fmt::Display for Refusal {
    /// What the daemon said, and its error number.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.message {
            Some(message) => write!(formatter, "{message} ({})", self.result),
            None => write!(formatter, "error {}", self.result),
        }
    }
}

/// `Core::Info`: the daemon.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoreInfo {
    /// A cookie the daemon chose.
    pub cookie: u32,
    /// The user it runs as.
    pub user_name: Option<Text>,
    /// The host it runs on.
    pub host_name: Option<Text>,
    /// Its version, as `pipewire --version` says it.
    pub version: Option<Text>,
    /// Its name.
    pub name: Option<Text>,
    /// Its properties, where the event says them.
    pub properties: Option<Properties>,
}

/// `Client::Info`: a client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientInfo {
    /// Its global's id.
    pub id: u32,
    /// Its properties, where the event says them.
    pub properties: Option<Properties>,
}

/// A parameter of an object, and what may be done with it
/// (`struct spa_param_info`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParamInfo {
    /// The parameter (`enum spa_param_type`).
    pub id: u32,
    /// What may be done (`SPA_PARAM_INFO_*`).
    pub flags: u32,
}

impl ParamInfo {
    /// `SPA_PARAM_INFO_READ`: the parameter may be read.
    pub const READ: u32 = 1 << 1;
    /// `SPA_PARAM_INFO_READWRITE`: it may be read and set.
    pub const READWRITE: u32 = 0b110;
}

/// A node's state (`enum pw_node_state`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NodeState {
    /// `PW_NODE_STATE_ERROR`, and what the daemon said of it.
    Error(Option<Text>),
    /// `PW_NODE_STATE_CREATING`.
    Creating,
    /// `PW_NODE_STATE_SUSPENDED`.
    Suspended,
    /// `PW_NODE_STATE_IDLE`.
    Idle,
    /// `PW_NODE_STATE_RUNNING`: it processes media.
    Running,
}

/// `Node::Info`: a node, each part where the event says it changed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeInfo {
    /// Its global's id.
    pub id: u32,
    /// The most input ports it may have.
    pub most_input_ports: u32,
    /// The most output ports it may have.
    pub most_output_ports: u32,
    /// How many input ports it has.
    pub input_ports: Option<u32>,
    /// How many output ports it has.
    pub output_ports: Option<u32>,
    /// Its state.
    pub state: Option<NodeState>,
    /// Its properties.
    pub properties: Option<Properties>,
    /// Its parameters.
    pub params: Option<Vec<ParamInfo>>,
}

/// A link's state (`enum pw_link_state`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LinkState {
    /// `PW_LINK_STATE_ERROR`, and what the daemon said of it.
    Error(Option<Text>),
    /// `PW_LINK_STATE_UNLINKED`.
    Unlinked,
    /// `PW_LINK_STATE_INIT`.
    Init,
    /// `PW_LINK_STATE_NEGOTIATING`.
    Negotiating,
    /// `PW_LINK_STATE_ALLOCATING`.
    Allocating,
    /// `PW_LINK_STATE_PAUSED`.
    Paused,
    /// `PW_LINK_STATE_ACTIVE`: media flows through it.
    Active,
}

/// `Link::Info`: a link, each part where the event says it changed.
#[derive(Debug, Clone, PartialEq)]
pub struct LinkInfo {
    /// Its global's id.
    pub id: u32,
    /// The global of the node it links from.
    pub output_node: u32,
    /// The global of the port it links from.
    pub output_port: u32,
    /// The global of the node it links to.
    pub input_node: u32,
    /// The global of the port it links to.
    pub input_port: u32,
    /// Its state.
    pub state: Option<LinkState>,
    /// The format of what flows through it, where one is agreed.
    pub format: Option<Value>,
    /// Its properties.
    pub properties: Option<Properties>,
}

/// A port's direction (`enum pw_direction`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    /// `PW_DIRECTION_INPUT`.
    Input,
    /// `PW_DIRECTION_OUTPUT`.
    Output,
}

impl Direction {
    /// Its number (`enum spa_direction`).
    #[must_use]
    pub const fn number(self) -> u32 {
        match self {
            Self::Input => 0,
            Self::Output => 1,
        }
    }

    /// The direction of `number`, where it is one.
    #[must_use]
    pub const fn of(number: i64) -> Option<Self> {
        match number {
            0 => Some(Self::Input),
            1 => Some(Self::Output),
            _ => None,
        }
    }
}

/// `Port::Info`: a port, each part where the event says it changed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortInfo {
    /// Its global's id.
    pub id: u32,
    /// Its direction.
    pub direction: Direction,
    /// Its properties.
    pub properties: Option<Properties>,
    /// Its parameters.
    pub params: Option<Vec<ParamInfo>>,
}

/// `Device::Info`: a device, each part where the event says it changed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceInfo {
    /// Its global's id.
    pub id: u32,
    /// Its properties.
    pub properties: Option<Properties>,
    /// Its parameters.
    pub params: Option<Vec<ParamInfo>>,
}

/// `Factory::Info`: a factory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FactoryInfo {
    /// Its global's id.
    pub id: u32,
    /// Its name, what [`CoreMethod::CreateObject`] names it by.
    pub name: Text,
    /// The type of the objects it makes, as the protocol names it.
    pub kind: Text,
    /// The version of their interface.
    pub version: u32,
    /// Its properties, where the event says they changed.
    pub properties: Option<Properties>,
}

/// `Metadata::Property`: a key of an object set, or taken away.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetadataProperty {
    /// The global of the metadata object.
    pub object: u32,
    /// The global the key is said of.
    pub subject: u32,
    /// The key; none where every key of the subject was taken away.
    pub key: Option<Text>,
    /// The value's type, where it is said.
    pub kind: Option<Text>,
    /// The value; none where the key was taken away.
    pub value: Option<Text>,
}

/// `Node::Param`, `Port::Param` and `Device::Param`: one value of a
/// parameter.
#[derive(Debug, Clone, PartialEq)]
pub struct Param {
    /// The global of the object.
    pub object: u32,
    /// The sequence of the request it answers.
    pub sequence: i32,
    /// The parameter (`enum spa_param_type`).
    pub id: u32,
    /// The value's index.
    pub index: u32,
    /// The index of the next value.
    pub next: u32,
    /// The value.
    pub param: Value,
}

/// An event of the daemon's.
#[derive(Debug, Clone, PartialEq)]
pub enum Event {
    /// `Core::Info`.
    CoreInfo(CoreInfo),
    /// `Core::Done`: every message before the `Sync` of `id` and
    /// `sequence` is done. The daemon also sends one of its own, of no
    /// object (`SPA_ID_INVALID`) and sequence 0, to a client with no
    /// registry yet, so that the registry's generation reaches it in the
    /// footer (`global.c`): a sync is ended only by the `Done` of its
    /// object and its sequence both.
    Done {
        /// The object the sync named.
        id: u32,
        /// The sync's sequence.
        sequence: i32,
    },
    /// `Core::Ping`: the daemon asks for a `Pong`.
    Ping {
        /// The object pinged.
        id: u32,
        /// Its sequence.
        sequence: i32,
    },
    /// `Core::Error`.
    Error(Refusal),
    /// `Core::RemoveId`: the daemon let go of the proxy's object.
    RemoveId(u32),
    /// `Core::BoundId` and `Core::BoundProps`: a proxy's object is the
    /// global `global`.
    Bound {
        /// The proxy's id.
        id: u32,
        /// The global's.
        global: u32,
    },
    /// `Core::AddMem`: memory, as the descriptor of the given index.
    AddMemory {
        /// The memory's id.
        id: u32,
        /// Its type (`enum spa_data_type`): `SPA_DATA_MemFd` or
        /// `SPA_DATA_DmaBuf`.
        kind: u32,
        /// The index of its descriptor among those of its message.
        descriptor: i64,
        /// Its flags (`PW_MEMBLOCK_FLAG_*`): readable, writable.
        flags: u32,
    },
    /// `Core::RemoveMem`.
    RemoveMemory(u32),
    /// `Registry::Global`: a global the client may see.
    Global(Global),
    /// `Registry::GlobalRemove`: a global gone, or no longer seen.
    GlobalRemove(u32),
    /// `Client::Info`.
    ClientInfo(ClientInfo),
    /// `Client::Permissions`: entries of the client's permissions from
    /// `index` on, each an id and its bits.
    Permissions {
        /// The first entry's index.
        index: u32,
        /// Each entry's id and bits.
        entries: Vec<(u32, u32)>,
    },
    /// `Node::Info`.
    NodeInfo(NodeInfo),
    /// `Link::Info`.
    LinkInfo(LinkInfo),
    /// `Port::Info`.
    PortInfo(PortInfo),
    /// `Device::Info`.
    DeviceInfo(DeviceInfo),
    /// `Factory::Info`.
    FactoryInfo(FactoryInfo),
    /// `Metadata::Property`.
    MetadataProperty(MetadataProperty),
    /// `Node::Param`, `Port::Param` or `Device::Param`.
    Param(Param),
    /// An event of the client's own client node.
    ClientNode(ClientNodeEvent),
    /// An event of a node, a link, a port, a device or a metadata object
    /// the connection could not read:
    /// their payloads carry PODs other clients chose, which SPA's reader
    /// takes and this one may refuse. Made by the connection in the
    /// event's place, never by [`Event::of`].
    Unreadable {
        /// The global of the object it was for.
        object: u32,
        /// The object's interface.
        interface: Interface,
        /// The event's opcode.
        opcode: u8,
    },
}

impl Event {
    /// The event `message` is, sent to an object of `interface` that is
    /// the global `global` (the core's and the registry's, none).
    ///
    /// # Errors
    ///
    /// [`Error`] where it is no event of the interface's, or not of its
    /// shape.
    pub fn of(interface: Interface, global: u32, message: &Message) -> Result<Self, Error> {
        let opcode = message.opcode;
        let unknown = Error::Opcode {
            interface: interface.word(),
            opcode,
        };
        let name = event_name(interface, opcode).ok_or(unknown)?;
        let mut fields = Fields::of(interface, name, &message.payload)?;
        let event = match (interface, opcode) {
            (Interface::Core, 0) => core_info(&mut fields)?,
            (Interface::Core, 1) => Self::Done {
                id: fields.word()?,
                sequence: fields.int()?,
            },
            (Interface::Core, 2) => Self::Ping {
                id: fields.word()?,
                sequence: fields.int()?,
            },
            (Interface::Core, 3) => Self::Error(Refusal {
                id: fields.word()?,
                sequence: fields.int()?,
                result: fields.int()?,
                message: fields.text()?,
            }),
            (Interface::Core, 4) => Self::RemoveId(fields.word()?),
            (Interface::Core, 5) => Self::Bound {
                id: fields.word()?,
                global: fields.word()?,
            },
            (Interface::Core, 8) => {
                let bound = Self::Bound {
                    id: fields.word()?,
                    global: fields.word()?,
                };
                // The global's properties, which its `Registry::Global`
                // says again.
                fields.properties()?;
                bound
            }
            (Interface::Core, 6) => Self::AddMemory {
                id: fields.word()?,
                kind: fields.id()?,
                descriptor: fields.descriptor()?,
                flags: fields.word()?,
            },
            // 7, the last the core defines.
            (Interface::Core, _) => Self::RemoveMemory(fields.word()?),
            (Interface::Registry, 0) => Self::Global(Global {
                id: fields.word()?,
                permissions: crate::permissions::Permissions::from_bits_retain(fields.word()?),
                kind: fields.text()?.unwrap_or_default(),
                version: fields.word()?,
                properties: fields.properties()?,
            }),
            (Interface::Registry, _) => Self::GlobalRemove(fields.word()?),
            (Interface::Client, 0) => {
                let id = fields.word()?;
                let mask = fields.long()?;
                let properties = fields.properties()?;
                Self::ClientInfo(ClientInfo {
                    id,
                    properties: changed(mask, 0, properties),
                })
            }
            (Interface::Client, _) => {
                let index = fields.word()?;
                Self::Permissions {
                    index,
                    entries: fields.permissions()?,
                }
            }
            (Interface::Node, 0) => node_info(&mut fields)?,
            (Interface::Link, _) => link_info(&mut fields)?,
            (Interface::Port, 0) => port_info(&mut fields)?,
            (Interface::Device, 0) => device_info(&mut fields)?,
            (Interface::Factory, _) => factory_info(&mut fields)?,
            (Interface::Metadata, _) => Self::MetadataProperty(MetadataProperty {
                object: global,
                subject: fields.word()?,
                key: fields.text()?,
                kind: fields.text()?,
                value: fields.text()?,
            }),
            (Interface::ClientNode, _) => {
                Self::ClientNode(ClientNodeEvent::of(opcode, &mut fields)?)
            }
            (Interface::Node | Interface::Port | Interface::Device, _) => Self::Param(Param {
                object: global,
                sequence: fields.int()?,
                id: fields.id()?,
                index: fields.word()?,
                next: fields.word()?,
                param: fields.value()?,
            }),
        };
        Ok(event)
    }
}

/// The name of the event `opcode` of `interface`, where it defines one.
const fn event_name(interface: Interface, opcode: u8) -> Option<&'static str> {
    if let Interface::ClientNode = interface {
        return client_node::event_name(opcode);
    }
    Some(match (interface, opcode) {
        (Interface::Core, 1) => "Done",
        (Interface::Core, 2) => "Ping",
        (Interface::Core, 3) => "Error",
        (Interface::Core, 4) => "RemoveId",
        (Interface::Core, 5) => "BoundId",
        (Interface::Core, 6) => "AddMem",
        (Interface::Core, 7) => "RemoveMem",
        (Interface::Core, 8) => "BoundProps",
        (Interface::Registry, 0) => "Global",
        (Interface::Registry, 1) => "GlobalRemove",
        (
            Interface::Core
            | Interface::Client
            | Interface::Node
            | Interface::Link
            | Interface::Port
            | Interface::Device
            | Interface::Factory,
            0,
        ) => "Info",
        (Interface::Metadata, 0) => "Property",
        (Interface::Client, 1) => "Permissions",
        (Interface::Node | Interface::Port | Interface::Device, 1) => "Param",
        _ => return None,
    })
}

/// `part` where bit `bit` of `mask` says it changed: the protocol carries
/// every part whatever the mask says, and one the mask leaves out says
/// nothing.
fn changed<T>(mask: u64, bit: u32, part: T) -> Option<T> {
    (mask & (1 << bit) != 0).then_some(part)
}

/// `Core::Info`'s fields.
fn core_info(fields: &mut Fields<'_>) -> Result<Event, Error> {
    fields.word()?;
    let cookie = fields.word()?;
    let user_name = fields.text()?;
    let host_name = fields.text()?;
    let version = fields.text()?;
    let name = fields.text()?;
    let mask = fields.long()?;
    let properties = fields.properties()?;
    Ok(Event::CoreInfo(CoreInfo {
        cookie,
        user_name,
        host_name,
        version,
        name,
        properties: changed(mask, 0, properties),
    }))
}

/// `Node::Info`'s fields.
fn node_info(fields: &mut Fields<'_>) -> Result<Event, Error> {
    let id = fields.word()?;
    let most_input_ports = fields.word()?;
    let most_output_ports = fields.word()?;
    let mask = fields.long()?;
    let input_ports = fields.word()?;
    let output_ports = fields.word()?;
    let state = fields.id()?;
    let error = fields.text()?;
    let properties = fields.properties()?;
    let params = fields.params()?;
    let state = match state.cast_signed() {
        -1 => NodeState::Error(error),
        0 => NodeState::Creating,
        1 => NodeState::Suspended,
        2 => NodeState::Idle,
        3 => NodeState::Running,
        other => {
            return Err(Error::State {
                interface: fields.interface.word(),
                state: i64::from(other),
            });
        }
    };
    Ok(Event::NodeInfo(NodeInfo {
        id,
        most_input_ports,
        most_output_ports,
        input_ports: changed(mask, 0, input_ports),
        output_ports: changed(mask, 1, output_ports),
        state: changed(mask, 2, state),
        properties: changed(mask, 3, properties),
        params: changed(mask, 4, params),
    }))
}

/// `Device::Info`'s fields.
fn device_info(fields: &mut Fields<'_>) -> Result<Event, Error> {
    let id = fields.word()?;
    let mask = fields.long()?;
    let properties = fields.properties()?;
    let params = fields.params()?;
    Ok(Event::DeviceInfo(DeviceInfo {
        id,
        properties: changed(mask, 0, properties),
        params: changed(mask, 1, params),
    }))
}

/// `Factory::Info`'s fields: its name and type are strings, never none.
fn factory_info(fields: &mut Fields<'_>) -> Result<Event, Error> {
    let id = fields.word()?;
    let name = fields.text()?.ok_or_else(|| fields.shape())?;
    let kind = fields.text()?.ok_or_else(|| fields.shape())?;
    let version = fields.word()?;
    let mask = fields.long()?;
    let properties = fields.properties()?;
    Ok(Event::FactoryInfo(FactoryInfo {
        id,
        name,
        kind,
        version,
        properties: changed(mask, 0, properties),
    }))
}

/// `Port::Info`'s fields.
fn port_info(fields: &mut Fields<'_>) -> Result<Event, Error> {
    let id = fields.word()?;
    let direction = fields.int()?;
    let direction = Direction::of(i64::from(direction)).ok_or(Error::State {
        interface: Interface::Port.word(),
        state: i64::from(direction),
    })?;
    let mask = fields.long()?;
    let properties = fields.properties()?;
    let params = fields.params()?;
    Ok(Event::PortInfo(PortInfo {
        id,
        direction,
        properties: changed(mask, 0, properties),
        params: changed(mask, 1, params),
    }))
}

/// `Link::Info`'s fields.
fn link_info(fields: &mut Fields<'_>) -> Result<Event, Error> {
    let id = fields.word()?;
    let output_node = fields.word()?;
    let output_port = fields.word()?;
    let input_node = fields.word()?;
    let input_port = fields.word()?;
    let mask = fields.long()?;
    let state = fields.int()?;
    let error = fields.text()?;
    let format = fields.value()?;
    let properties = fields.properties()?;
    let state = match state {
        -2 => LinkState::Error(error),
        -1 => LinkState::Unlinked,
        0 => LinkState::Init,
        1 => LinkState::Negotiating,
        2 => LinkState::Allocating,
        3 => LinkState::Paused,
        4 => LinkState::Active,
        other => {
            return Err(Error::State {
                interface: fields.interface.word(),
                state: i64::from(other),
            });
        }
    };
    let format = match format {
        Value::None => None,
        format => Some(format),
    };
    Ok(Event::LinkInfo(LinkInfo {
        id,
        output_node,
        output_port,
        input_node,
        input_port,
        state: changed(mask, 0, state),
        format: changed(mask, 1, format).flatten(),
        properties: changed(mask, 2, properties),
    }))
}

/// An event's fields, read in their order.
pub(crate) struct Fields<'a> {
    /// The interface of the event.
    interface: Interface,
    /// The event's name.
    event: &'static str,
    /// The fields not yet read.
    rest: std::slice::Iter<'a, Value>,
}

impl<'a> Fields<'a> {
    /// The fields of `payload`, which must be a struct.
    fn of(interface: Interface, event: &'static str, payload: &'a Value) -> Result<Self, Error> {
        let fields = Self {
            interface,
            event,
            rest: [].iter(),
        };
        match payload {
            Value::Struct(values) => Ok(Self {
                rest: values.iter(),
                ..fields
            }),
            _ => Err(fields.shape()),
        }
    }

    /// The error of a field that is missing or of another type.
    pub(crate) const fn shape(&self) -> Error {
        Error::Shape {
            interface: self.interface.word(),
            event: self.event,
        }
    }

    /// The next field.
    pub(crate) fn value(&mut self) -> Result<Value, Error> {
        self.rest.next().cloned().ok_or_else(|| self.shape())
    }

    /// The next field, an `Int`.
    pub(crate) fn int(&mut self) -> Result<i32, Error> {
        match self.rest.next() {
            Some(Value::Int(value)) => Ok(*value),
            _ => Err(self.shape()),
        }
    }

    /// The next field, an `Int` carrying a 32-bit word: an id, a count, a
    /// permission's bits.
    pub(crate) fn word(&mut self) -> Result<u32, Error> {
        self.int().map(i32::cast_unsigned)
    }

    /// The next field, an `Id`.
    pub(crate) fn id(&mut self) -> Result<u32, Error> {
        match self.rest.next() {
            Some(Value::Id(value)) => Ok(*value),
            _ => Err(self.shape()),
        }
    }

    /// The next field, a `Long`.
    fn long(&mut self) -> Result<u64, Error> {
        match self.rest.next() {
            Some(Value::Long(value)) => Ok(value.cast_unsigned()),
            _ => Err(self.shape()),
        }
    }

    /// The next field, an `Fd`.
    pub(crate) fn descriptor(&mut self) -> Result<i64, Error> {
        match self.rest.next() {
            Some(Value::Fd(value)) => Ok(*value),
            _ => Err(self.shape()),
        }
    }

    /// The next field, a `String` or a `None`, which C reads as a null
    /// pointer.
    fn text(&mut self) -> Result<Option<Text>, Error> {
        match self.rest.next() {
            Some(Value::String(text)) => Ok(Some(text.clone())),
            Some(Value::None) => Ok(None),
            _ => Err(self.shape()),
        }
    }

    /// The next field, a dictionary.
    fn properties(&mut self) -> Result<Properties, Error> {
        let value = self.rest.next().ok_or_else(|| self.shape())?;
        Properties::try_from(value).map_err(|source| Error::Dictionary {
            interface: self.interface.word(),
            event: self.event,
            source,
        })
    }

    /// The next field, a struct of a count and that many pairs of `Int`s.
    fn pairs(&mut self) -> Result<Vec<(Value, Value)>, Error> {
        let Some(Value::Struct(values)) = self.rest.next() else {
            return Err(self.shape());
        };
        let Some((Value::Int(count), entries)) = values.split_first() else {
            return Err(self.shape());
        };
        if usize::try_from(*count)
            .ok()
            .and_then(|count| count.checked_mul(2))
            != Some(entries.len())
        {
            return Err(self.shape());
        }
        Ok(entries
            .as_chunks::<2>()
            .0
            .iter()
            .map(|[first, second]| (first.clone(), second.clone()))
            .collect())
    }

    /// The next field, a struct of a count and each parameter's `Id` and
    /// `Int` flags.
    fn params(&mut self) -> Result<Vec<ParamInfo>, Error> {
        self.pairs()?
            .into_iter()
            .map(|pair| match pair {
                (Value::Id(id), Value::Int(flags)) => Ok(ParamInfo {
                    id,
                    flags: flags.cast_unsigned(),
                }),
                _ => Err(self.shape()),
            })
            .collect()
    }

    /// The next field, a struct of a count and each permission's id and
    /// bits, two `Int`s.
    fn permissions(&mut self) -> Result<Vec<(u32, u32)>, Error> {
        self.pairs()?
            .into_iter()
            .map(|pair| match pair {
                (Value::Int(id), Value::Int(bits)) => {
                    Ok((id.cast_unsigned(), bits.cast_unsigned()))
                }
                _ => Err(self.shape()),
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::{
        ClientInfo, ClientMethod, CoreInfo, CoreMethod, DeviceInfo, Direction, Error, Event,
        FactoryInfo, Interface, LinkInfo, LinkState, MetadataMethod, MetadataProperty, NodeInfo,
        NodeState, ObjectMethod, Param, ParamInfo, PortInfo, Refusal, bind, destroy,
    };
    use crate::message::{Footer, Message};
    use crate::permissions::{Permission, Permissions, Target};
    use crate::pod::{Text, Value};
    use crate::properties::{self, Properties};
    use crate::registry::Global;

    fn text(text: &str) -> Text {
        Text::new(text).expect("no zero")
    }

    fn string(word: &str) -> Value {
        Value::String(text(word))
    }

    /// A dictionary of one item, as `protocol.dox` lays one out.
    fn dictionary() -> Value {
        Value::Struct(vec![Value::Int(1), string("object.serial"), string("7")])
    }

    fn properties() -> Properties {
        Properties::new().with(text("object.serial"), text("7"))
    }

    /// The event `opcode` of `interface` whose payload is a struct of
    /// `fields`, sent to an object that is the global 40.
    fn event(interface: Interface, opcode: u8, fields: Vec<Value>) -> Result<Event, Error> {
        let message = Message {
            id: 9,
            opcode,
            sequence: 0,
            descriptors: 0,
            payload: Value::Struct(fields),
            footer: Footer::default(),
        };
        Event::of(interface, 40, &message)
    }

    /// Every event this client reads, as `protocol.dox` documents its
    /// fields, and what it is read as.
    #[expect(
        clippy::too_many_lines,
        reason = "a table, one row for each event this client reads"
    )]
    fn documented() -> Vec<(Interface, u8, Vec<Value>, Event)> {
        vec![
            (
                Interface::Core,
                0,
                vec![
                    Value::Int(0),
                    Value::Int(77),
                    string("person"),
                    string("host"),
                    string("1.4.2"),
                    string("pipewire-0"),
                    Value::Long(1),
                    dictionary(),
                ],
                Event::CoreInfo(CoreInfo {
                    cookie: 77,
                    user_name: Some(text("person")),
                    host_name: Some(text("host")),
                    version: Some(text("1.4.2")),
                    name: Some(text("pipewire-0")),
                    properties: Some(properties()),
                }),
            ),
            (
                Interface::Core,
                1,
                vec![Value::Int(0), Value::Int(5)],
                Event::Done { id: 0, sequence: 5 },
            ),
            (
                Interface::Core,
                2,
                vec![Value::Int(0), Value::Int(-3)],
                Event::Ping {
                    id: 0,
                    sequence: -3,
                },
            ),
            (
                Interface::Core,
                3,
                vec![
                    Value::Int(4),
                    Value::Int(9),
                    Value::Int(-13),
                    string("no permission"),
                ],
                Event::Error(Refusal {
                    id: 4,
                    sequence: 9,
                    result: -13,
                    message: Some(text("no permission")),
                }),
            ),
            (Interface::Core, 4, vec![Value::Int(4)], Event::RemoveId(4)),
            (
                Interface::Core,
                5,
                vec![Value::Int(4), Value::Int(31)],
                Event::Bound { id: 4, global: 31 },
            ),
            (
                Interface::Core,
                6,
                vec![Value::Int(2), Value::Id(2), Value::Fd(0), Value::Int(3)],
                Event::AddMemory {
                    id: 2,
                    kind: 2,
                    descriptor: 0,
                    flags: 3,
                },
            ),
            (
                Interface::Core,
                7,
                vec![Value::Int(2)],
                Event::RemoveMemory(2),
            ),
            (
                Interface::Core,
                8,
                vec![Value::Int(4), Value::Int(31), dictionary()],
                Event::Bound { id: 4, global: 31 },
            ),
            (
                Interface::Registry,
                0,
                vec![
                    Value::Int(31),
                    Value::Int(0o710),
                    string("PipeWire:Interface:Node"),
                    Value::Int(3),
                    dictionary(),
                ],
                Event::Global(Global {
                    id: 31,
                    permissions: Permissions::ALL,
                    kind: text("PipeWire:Interface:Node"),
                    version: 3,
                    properties: properties(),
                }),
            ),
            (
                Interface::Registry,
                1,
                vec![Value::Int(31)],
                Event::GlobalRemove(31),
            ),
            (
                Interface::Client,
                0,
                vec![Value::Int(35), Value::Long(1), dictionary()],
                Event::ClientInfo(ClientInfo {
                    id: 35,
                    properties: Some(properties()),
                }),
            ),
            (
                Interface::Client,
                1,
                vec![
                    Value::Int(0),
                    Value::Struct(vec![
                        Value::Int(2),
                        Value::Int(-1),
                        Value::Int(0o400),
                        Value::Int(31),
                        Value::Int(0),
                    ]),
                ],
                Event::Permissions {
                    index: 0,
                    entries: vec![(u32::MAX, 0o400), (31, 0)],
                },
            ),
            (
                Interface::Node,
                0,
                vec![
                    Value::Int(31),
                    Value::Int(0),
                    Value::Int(1),
                    Value::Long(0b1_1111),
                    Value::Int(0),
                    Value::Int(1),
                    Value::Id(3),
                    Value::None,
                    dictionary(),
                    Value::Struct(vec![Value::Int(1), Value::Id(2), Value::Int(4)]),
                ],
                Event::NodeInfo(NodeInfo {
                    id: 31,
                    most_input_ports: 0,
                    most_output_ports: 1,
                    input_ports: Some(0),
                    output_ports: Some(1),
                    state: Some(NodeState::Running),
                    properties: Some(properties()),
                    params: Some(vec![ParamInfo { id: 2, flags: 4 }]),
                }),
            ),
            (
                Interface::Node,
                1,
                vec![
                    Value::Int(1),
                    Value::Id(4),
                    Value::Int(0),
                    Value::Int(1),
                    Value::None,
                ],
                Event::Param(Param {
                    object: 40,
                    sequence: 1,
                    id: 4,
                    index: 0,
                    next: 1,
                    param: Value::None,
                }),
            ),
            (
                Interface::Link,
                0,
                vec![
                    Value::Int(50),
                    Value::Int(31),
                    Value::Int(32),
                    Value::Int(41),
                    Value::Int(42),
                    Value::Long(0b111),
                    Value::Int(4),
                    Value::None,
                    Value::Int(1),
                    dictionary(),
                ],
                Event::LinkInfo(LinkInfo {
                    id: 50,
                    output_node: 31,
                    output_port: 32,
                    input_node: 41,
                    input_port: 42,
                    state: Some(LinkState::Active),
                    format: Some(Value::Int(1)),
                    properties: Some(properties()),
                }),
            ),
            (
                Interface::Port,
                0,
                vec![
                    Value::Int(32),
                    Value::Int(1),
                    Value::Long(0b11),
                    dictionary(),
                    Value::Struct(vec![Value::Int(0)]),
                ],
                Event::PortInfo(PortInfo {
                    id: 32,
                    direction: Direction::Output,
                    properties: Some(properties()),
                    params: Some(Vec::new()),
                }),
            ),
            (
                Interface::Port,
                1,
                vec![
                    Value::Int(2),
                    Value::Id(3),
                    Value::Int(1),
                    Value::Int(2),
                    Value::Int(9),
                ],
                Event::Param(Param {
                    object: 40,
                    sequence: 2,
                    id: 3,
                    index: 1,
                    next: 2,
                    param: Value::Int(9),
                }),
            ),
            (
                Interface::Device,
                0,
                vec![
                    Value::Int(41),
                    Value::Long(0b11),
                    dictionary(),
                    Value::Struct(vec![Value::Int(1), Value::Id(9), Value::Int(6)]),
                ],
                Event::DeviceInfo(DeviceInfo {
                    id: 41,
                    properties: Some(properties()),
                    params: Some(vec![ParamInfo { id: 9, flags: 6 }]),
                }),
            ),
            (
                Interface::Device,
                1,
                vec![
                    Value::Int(0x4000_0003),
                    Value::Id(8),
                    Value::Int(0),
                    Value::Int(1),
                    Value::Int(7),
                ],
                Event::Param(Param {
                    object: 40,
                    sequence: 0x4000_0003,
                    id: 8,
                    index: 0,
                    next: 1,
                    param: Value::Int(7),
                }),
            ),
            (
                Interface::Factory,
                0,
                vec![
                    Value::Int(6),
                    string("link-factory"),
                    string("PipeWire:Interface:Link"),
                    Value::Int(3),
                    Value::Long(1),
                    dictionary(),
                ],
                Event::FactoryInfo(FactoryInfo {
                    id: 6,
                    name: text("link-factory"),
                    kind: text("PipeWire:Interface:Link"),
                    version: 3,
                    properties: Some(properties()),
                }),
            ),
            (
                Interface::Metadata,
                0,
                vec![
                    Value::Int(0),
                    string("default.audio.sink"),
                    string("Spa:String:JSON"),
                    string("{\"name\":\"sink\"}"),
                ],
                Event::MetadataProperty(MetadataProperty {
                    object: 40,
                    subject: 0,
                    key: Some(text("default.audio.sink")),
                    kind: Some(text("Spa:String:JSON")),
                    value: Some(text("{\"name\":\"sink\"}")),
                }),
            ),
        ]
    }

    /// Verifies: REQ-PIPEWIRE-12. Technique: partition. Oracle: specification.
    #[test]
    fn a_key_taken_away_and_every_key_cleared_are_read_as_none() {
        assert_eq!(
            event(
                Interface::Metadata,
                0,
                vec![Value::Int(0), Value::None, Value::None, Value::None]
            ),
            Ok(Event::MetadataProperty(MetadataProperty {
                object: 40,
                subject: 0,
                key: None,
                kind: None,
                value: None,
            }))
        );
    }

    /// Verifies: REQ-PIPEWIRE-10. Technique: partition. Oracle: specification.
    #[test]
    fn a_factory_without_a_name_or_a_type_is_refused() {
        for at in [1, 2] {
            let mut fields = vec![
                Value::Int(6),
                string("link-factory"),
                string("PipeWire:Interface:Link"),
                Value::Int(3),
                Value::Long(0),
                dictionary(),
            ];
            fields[at] = Value::None;
            assert_eq!(
                event(Interface::Factory, 0, fields),
                Err(Error::Shape {
                    interface: "PipeWire:Interface:Factory",
                    event: "Info"
                })
            );
        }
    }

    /// Verifies: REQ-PIPEWIRE-5. Technique: partition. Oracle: specification.
    #[test]
    fn every_event_this_client_reads_is_read_as_protocol_dox_documents_it() {
        for (interface, opcode, fields, expected) in documented() {
            assert_eq!(event(interface, opcode, fields), Ok(expected));
        }
    }

    /// Verifies: REQ-PIPEWIRE-5. Technique: partition. Oracle: specification.
    #[test]
    fn fields_after_those_an_event_defines_are_passed_over() {
        for (interface, opcode, mut fields, expected) in documented() {
            fields.push(Value::Int(1));
            assert_eq!(event(interface, opcode, fields), Ok(expected));
        }
    }

    /// Verifies: REQ-PIPEWIRE-5. Technique: partition. Oracle: specification.
    #[test]
    fn every_event_missing_its_last_field_or_with_one_of_another_type_is_refused() {
        for (interface, opcode, fields, _) in documented() {
            let mut short = fields.clone();
            short.pop();
            assert!(
                event(interface, opcode, short).is_err(),
                "{interface:?} {opcode}"
            );
            // A link's format and a parameter's value are any POD.
            let any = match (interface, opcode) {
                (Interface::Link, 0) => Some(8),
                (Interface::Node | Interface::Port | Interface::Device, 1) => Some(4),
                _ => None,
            };
            for at in (0..fields.len()).filter(|at| Some(*at) != any) {
                let mut wrong = fields.clone();
                wrong[at] = Value::Bitmap(Vec::new());
                assert!(
                    event(interface, opcode, wrong).is_err(),
                    "{interface:?} {opcode} field {at}"
                );
            }
        }
    }

    /// Verifies: REQ-PIPEWIRE-5, REQ-PIPEWIRE-6. Technique: partition. Oracle: specification.
    #[test]
    fn a_list_s_entry_not_of_its_two_types_is_refused() {
        let node = |params: Vec<Value>| {
            event(
                Interface::Node,
                0,
                vec![
                    Value::Int(31),
                    Value::Int(0),
                    Value::Int(1),
                    Value::Long(0b1_0000),
                    Value::Int(0),
                    Value::Int(1),
                    Value::Id(3),
                    Value::None,
                    dictionary(),
                    Value::Struct(params),
                ],
            )
        };
        assert!(node(vec![Value::Int(1), Value::Id(3), Value::Int(0)]).is_ok());
        assert!(node(vec![Value::Int(1), Value::Int(3), Value::Int(0)]).is_err());
        let permissions = |entries: Vec<Value>| {
            event(
                Interface::Client,
                1,
                vec![Value::Int(0), Value::Struct(entries)],
            )
        };
        assert!(permissions(vec![Value::Int(1), Value::Int(5), Value::Int(0)]).is_ok());
        assert!(permissions(vec![Value::Int(1), Value::Id(5), Value::Int(0)]).is_err());
    }

    /// Verifies: REQ-PIPEWIRE-5. Technique: decision-table. Oracle: specification.
    #[test]
    fn a_part_the_change_mask_leaves_out_says_nothing() {
        let node = event(
            Interface::Node,
            0,
            vec![
                Value::Int(31),
                Value::Int(0),
                Value::Int(1),
                Value::Long(0b0_0100),
                Value::Int(0),
                Value::Int(1),
                Value::Id((-1_i32).cast_unsigned()),
                string("no driver"),
                dictionary(),
                Value::Struct(vec![Value::Int(0)]),
            ],
        );
        assert_eq!(
            node,
            Ok(Event::NodeInfo(NodeInfo {
                id: 31,
                most_input_ports: 0,
                most_output_ports: 1,
                input_ports: None,
                output_ports: None,
                state: Some(NodeState::Error(Some(text("no driver")))),
                properties: None,
                params: None,
            }))
        );
        let link = event(
            Interface::Link,
            0,
            vec![
                Value::Int(50),
                Value::Int(31),
                Value::Int(32),
                Value::Int(41),
                Value::Int(42),
                Value::Long(0b011),
                Value::Int(-2),
                string("refused"),
                Value::None,
                dictionary(),
            ],
        );
        assert_eq!(
            link.map(|event| match event {
                Event::LinkInfo(info) => (info.state, info.format, info.properties),
                other => panic!("{other:?}"),
            }),
            Ok((Some(LinkState::Error(Some(text("refused")))), None, None))
        );
        let client = event(
            Interface::Client,
            0,
            vec![Value::Int(35), Value::Long(0), dictionary()],
        );
        assert_eq!(
            client,
            Ok(Event::ClientInfo(ClientInfo {
                id: 35,
                properties: None
            }))
        );
    }

    /// Verifies: REQ-PIPEWIRE-5. Technique: exhaustive. Oracle: specification.
    #[test]
    fn every_state_of_a_node_is_the_number_pw_gives_it_and_no_other() {
        let node = |state: i32| {
            event(
                Interface::Node,
                0,
                vec![
                    Value::Int(1),
                    Value::Int(0),
                    Value::Int(0),
                    Value::Long(0b100),
                    Value::Int(0),
                    Value::Int(0),
                    Value::Id(state.cast_unsigned()),
                    Value::None,
                    dictionary(),
                    Value::Struct(vec![Value::Int(0)]),
                ],
            )
            .map(|event| match event {
                Event::NodeInfo(info) => info.state,
                other => panic!("{other:?}"),
            })
        };
        assert_eq!(node(-1), Ok(Some(NodeState::Error(None))));
        assert_eq!(node(0), Ok(Some(NodeState::Creating)));
        assert_eq!(node(1), Ok(Some(NodeState::Suspended)));
        assert_eq!(node(2), Ok(Some(NodeState::Idle)));
        assert_eq!(node(3), Ok(Some(NodeState::Running)));
        assert_eq!(
            node(4),
            Err(Error::State {
                interface: "PipeWire:Interface:Node",
                state: 4
            })
        );
    }

    /// Verifies: REQ-PIPEWIRE-5. Technique: exhaustive. Oracle: specification.
    #[test]
    fn every_state_of_a_link_and_direction_of_a_port_is_the_number_pw_gives_it_and_no_other() {
        let link = |state: i32| {
            event(
                Interface::Link,
                0,
                vec![
                    Value::Int(1),
                    Value::Int(2),
                    Value::Int(3),
                    Value::Int(4),
                    Value::Int(5),
                    Value::Long(0b001),
                    Value::Int(state),
                    Value::None,
                    Value::None,
                    dictionary(),
                ],
            )
            .map(|event| match event {
                Event::LinkInfo(info) => info.state,
                other => panic!("{other:?}"),
            })
        };
        for (number, state) in [
            (-2, LinkState::Error(None)),
            (-1, LinkState::Unlinked),
            (0, LinkState::Init),
            (1, LinkState::Negotiating),
            (2, LinkState::Allocating),
            (3, LinkState::Paused),
            (4, LinkState::Active),
        ] {
            assert_eq!(link(number), Ok(Some(state)));
        }
        assert_eq!(
            link(5),
            Err(Error::State {
                interface: "PipeWire:Interface:Link",
                state: 5
            })
        );
        let port = event(
            Interface::Port,
            0,
            vec![
                Value::Int(1),
                Value::Int(0),
                Value::Long(0),
                dictionary(),
                Value::Struct(vec![Value::Int(0)]),
            ],
        );
        assert_eq!(
            port.map(|event| match event {
                Event::PortInfo(info) => info.direction,
                other => panic!("{other:?}"),
            }),
            Ok(Direction::Input)
        );
        let sideways = event(
            Interface::Port,
            0,
            vec![Value::Int(1), Value::Int(2), Value::Long(0)],
        );
        assert_eq!(
            sideways,
            Err(Error::State {
                interface: "PipeWire:Interface:Port",
                state: 2
            })
        );
    }

    /// Verifies: REQ-PIPEWIRE-5. Technique: exhaustive. Oracle: specification.
    #[test]
    fn every_opcode_an_interface_defines_no_event_for_is_refused() {
        for (interface, first_undefined) in [
            (Interface::Core, 9),
            (Interface::Registry, 2),
            (Interface::Client, 2),
            (Interface::Node, 2),
            (Interface::Link, 1),
            (Interface::Port, 2),
            (Interface::Device, 2),
            (Interface::Factory, 1),
            (Interface::Metadata, 1),
        ] {
            for opcode in [first_undefined, u8::MAX] {
                assert_eq!(
                    event(interface, opcode, Vec::new()),
                    Err(Error::Opcode {
                        interface: interface.word(),
                        opcode
                    })
                );
            }
        }
        assert_eq!(
            event(Interface::Registry, 0, Vec::new()),
            Err(Error::Shape {
                interface: "PipeWire:Interface:Registry",
                event: "Global"
            })
        );
    }

    /// Verifies: REQ-PIPEWIRE-5. Technique: partition. Oracle: specification.
    #[test]
    fn a_payload_that_is_no_struct_and_a_dictionary_that_is_none_are_refused() {
        let message = Message {
            id: 0,
            opcode: 4,
            sequence: 0,
            descriptors: 0,
            payload: Value::Int(4),
            footer: Footer::default(),
        };
        assert_eq!(
            Event::of(Interface::Core, 0, &message),
            Err(Error::Shape {
                interface: "PipeWire:Interface:Core",
                event: "RemoveId"
            })
        );
        assert_eq!(
            event(
                Interface::Client,
                0,
                vec![
                    Value::Int(1),
                    Value::Long(1),
                    Value::Struct(vec![Value::Int(1)])
                ]
            ),
            Err(Error::Dictionary {
                interface: "PipeWire:Interface:Client",
                event: "Info",
                source: properties::Error::Count {
                    counted: 1,
                    held: 0
                },
            })
        );
        assert_eq!(
            event(Interface::Client, 1, vec![Value::Int(0), Value::Int(0)]),
            Err(Error::Shape {
                interface: "PipeWire:Interface:Client",
                event: "Permissions"
            })
        );
        assert_eq!(
            event(
                Interface::Client,
                1,
                vec![Value::Int(0), Value::Struct(vec![Value::Long(0)])]
            ),
            Err(Error::Shape {
                interface: "PipeWire:Interface:Client",
                event: "Permissions"
            })
        );
        assert_eq!(
            event(
                Interface::Client,
                1,
                vec![Value::Int(0), Value::Struct(vec![Value::Int(1)])]
            ),
            Err(Error::Shape {
                interface: "PipeWire:Interface:Client",
                event: "Permissions"
            })
        );
    }

    /// Verifies: REQ-PIPEWIRE-5. Technique: exhaustive. Oracle: specification.
    #[test]
    fn every_interface_is_named_by_its_type_and_no_other_type_is_one() {
        for interface in Interface::ALL {
            assert_eq!(Interface::of(&text(interface.word())), Some(interface));
        }
        assert_eq!(Interface::of(&text("PipeWire:Interface:Profiler")), None);
    }

    /// The fields of `message`'s payload.
    fn fields(message: &Message) -> Vec<Value> {
        match &message.payload {
            Value::Struct(fields) => fields.clone(),
            other => panic!("{other:?}"),
        }
    }

    /// Verifies: REQ-PIPEWIRE-5, REQ-PIPEWIRE-6. Technique: partition. Oracle: specification.
    #[test]
    fn every_method_is_written_as_protocol_dox_documents_it() {
        let core = |method: CoreMethod| {
            let message = method.message(6);
            assert_eq!((message.id, message.sequence), (0, 6));
            (message.opcode, fields(&message))
        };
        assert_eq!(core(CoreMethod::Hello), (1, vec![Value::Int(4)]));
        assert_eq!(
            core(CoreMethod::Sync { sequence: 3 }),
            (2, vec![Value::Int(0), Value::Int(3)])
        );
        assert_eq!(
            core(CoreMethod::Pong {
                id: 0,
                sequence: -1
            }),
            (3, vec![Value::Int(0), Value::Int(-1)])
        );
        assert_eq!(
            core(CoreMethod::GetRegistry { new_id: 2 }),
            (5, vec![Value::Int(3), Value::Int(2)])
        );
        assert_eq!(
            core(CoreMethod::Destroy { id: 4 }),
            (7, vec![Value::Int(4)])
        );
        let bound = bind(2, 8, 35, Interface::Client, 3);
        assert_eq!((bound.id, bound.opcode, bound.sequence), (2, 1, 8));
        assert_eq!(
            fields(&bound),
            vec![
                Value::Int(35),
                string("PipeWire:Interface:Client"),
                Value::Int(3),
                Value::Int(3)
            ]
        );
        let client = |method: ClientMethod| {
            let message = method.message(3, 9);
            assert_eq!((message.id, message.sequence), (3, 9));
            (message.opcode, fields(&message))
        };
        assert_eq!(
            client(ClientMethod::UpdateProperties(properties())),
            (2, vec![dictionary()])
        );
        assert_eq!(
            client(ClientMethod::GetPermissions {
                index: 0,
                count: 1024
            }),
            (3, vec![Value::Int(0), Value::Int(1024)])
        );
        assert_eq!(
            client(ClientMethod::UpdatePermissions(vec![
                Permission {
                    target: Target::Default,
                    permissions: Permissions::READ,
                },
                Permission {
                    target: Target::Global(31),
                    permissions: Permissions::empty(),
                },
            ])),
            (
                4,
                vec![
                    Value::Int(2),
                    Value::Int(-1),
                    Value::Int(0o400),
                    Value::Int(31),
                    Value::Int(0)
                ]
            )
        );
    }

    /// Verifies: REQ-PIPEWIRE-10, REQ-PIPEWIRE-11, REQ-PIPEWIRE-12. Technique: partition. Oracle: specification.
    #[test]
    fn every_method_of_a_made_object_is_written_as_protocol_native_c_writes_it() {
        let made = CoreMethod::CreateObject {
            factory: text("link-factory"),
            interface: Interface::Link,
            properties: properties(),
            new_id: 5,
        }
        .message(4);
        assert_eq!((made.id, made.opcode, made.sequence), (0, 6, 4));
        assert_eq!(
            fields(&made),
            vec![
                string("link-factory"),
                string("PipeWire:Interface:Link"),
                Value::Int(3),
                dictionary(),
                Value::Int(5)
            ]
        );
        let destroyed = destroy(2, 7, 31);
        assert_eq!(
            (destroyed.id, destroyed.opcode, destroyed.sequence),
            (2, 2, 7)
        );
        assert_eq!(fields(&destroyed), vec![Value::Int(31)]);
        let object = |method: ObjectMethod| {
            let message = method.message(5, 9);
            assert_eq!((message.id, message.sequence), (5, 9));
            (message.opcode, fields(&message))
        };
        assert_eq!(
            object(ObjectMethod::SubscribeParams(vec![9, 13])),
            (1, vec![Value::Array(crate::pod::Elements::Id(vec![9, 13]))])
        );
        assert_eq!(
            object(ObjectMethod::EnumParams {
                sequence: 0x4000_0009,
                id: 8,
                index: 0,
                count: 0,
                filter: None,
            }),
            (
                2,
                vec![
                    Value::Int(0x4000_0009),
                    Value::Id(8),
                    Value::Int(0),
                    Value::Int(0),
                    Value::None
                ]
            )
        );
        assert_eq!(
            object(ObjectMethod::EnumParams {
                sequence: 1,
                id: 8,
                index: 2,
                count: 1,
                filter: Some(Value::Int(3)),
            })
            .1[2..],
            [Value::Int(2), Value::Int(1), Value::Int(3)]
        );
        assert_eq!(
            object(ObjectMethod::SetParam {
                id: 9,
                flags: 0,
                param: Value::Int(1),
            }),
            (3, vec![Value::Id(9), Value::Int(0), Value::Int(1)])
        );
        assert_eq!(
            object(ObjectMethod::SendCommand(Value::Int(1))),
            (4, vec![Value::Int(1)])
        );
    }

    /// Verifies: REQ-PIPEWIRE-12. Technique: partition. Oracle: specification.
    #[test]
    fn every_method_of_a_metadata_object_is_written_as_module_metadata_writes_it() {
        let metadata = |method: MetadataMethod| {
            let message = method.message(6, 10);
            assert_eq!((message.id, message.sequence), (6, 10));
            (message.opcode, fields(&message))
        };
        assert_eq!(
            metadata(MetadataMethod::SetProperty {
                subject: 0,
                key: text("default.audio.sink"),
                kind: Some(text("Spa:String:JSON")),
                value: Some(text("{}")),
            }),
            (
                1,
                vec![
                    Value::Int(0),
                    string("default.audio.sink"),
                    string("Spa:String:JSON"),
                    string("{}")
                ]
            )
        );
        assert_eq!(
            metadata(MetadataMethod::SetProperty {
                subject: 31,
                key: text("target.object"),
                kind: None,
                value: None,
            }),
            (
                1,
                vec![
                    Value::Int(31),
                    string("target.object"),
                    Value::None,
                    Value::None
                ]
            )
        );
        assert_eq!(metadata(MetadataMethod::Clear), (2, vec![Value::None]));
    }

    /// Verifies: REQ-PIPEWIRE-8. Technique: partition. Oracle: specification.
    #[test]
    fn a_refusal_says_the_daemon_s_words_and_its_error_number() {
        let refusal = Refusal {
            id: 3,
            sequence: 4,
            result: -13,
            message: Some(text("no permission")),
        };
        assert_eq!(refusal.to_string(), "no permission (-13)");
        let bare = Refusal {
            message: None,
            ..refusal
        };
        assert_eq!(bare.to_string(), "error -13");
    }
}
