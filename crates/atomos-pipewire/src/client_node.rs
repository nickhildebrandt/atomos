// SPDX-License-Identifier: Apache-2.0

//! The client node (`PipeWire:Interface:ClientNode`, version 6): a node of
//! the daemon's graph whose processing the client does -- the way every
//! stream of PipeWire's own client library reaches the graph
//! (`module-client-node`). The client says what the node and its ports
//! are and offer ([`ClientNodeMethod`]); the daemon tells it what was
//! chosen -- a port's format, the buffers, the memory each lies in, the
//! areas it exchanges them through, and the nodes to wake when it is done
//! ([`ClientNodeEvent`]).
//!
//! The events' fields are read as `protocol-native.c` of the client node
//! module writes them; a descriptor is its index among the message's, as
//! every event of the protocol carries one.

use crate::pod::Value;
use crate::properties::Properties;
use crate::protocol::{Direction, Error, Fields, Interface};

/// The version of the client node this client speaks:
/// `PW_VERSION_CLIENT_NODE`.
pub const VERSION: i32 = 6;

/// The factory that makes client nodes.
pub const FACTORY: &str = "client-node";

/// `SPA_ID_INVALID`: no id, as an area or a memory is named when it goes.
pub const NO_ID: u32 = u32::MAX;

/// A node's information as `ClientNode::Update` carries it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeUpdate {
    /// The most input ports it has (`max_input_ports`).
    pub most_input_ports: u32,
    /// The most output ports it has.
    pub most_output_ports: u32,
    /// Its flags (`SPA_NODE_FLAG_*`).
    pub flags: u64,
    /// Its properties.
    pub properties: Properties,
    /// Each parameter it has, with its flags (`SPA_PARAM_INFO_*`).
    pub params: Vec<(u32, u32)>,
}

/// A port's information as `ClientNode::PortUpdate` carries it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortUpdate {
    /// Its flags (`SPA_PORT_FLAG_*`).
    pub flags: u64,
    /// Its properties.
    pub properties: Properties,
    /// Each parameter it has, with its flags.
    pub params: Vec<(u32, u32)>,
}

/// What the client sends its client node.
#[derive(Debug, Clone, PartialEq)]
pub enum ClientNodeMethod {
    /// `ClientNode::Update`: the node's parameters and its information.
    Update {
        /// The node's parameters, each a POD object.
        params: Vec<Value>,
        /// Its information.
        info: NodeUpdate,
    },
    /// `ClientNode::PortUpdate`: a port's parameters and its information,
    /// the port made where it is new.
    PortUpdate {
        /// Its direction.
        direction: Direction,
        /// Its id.
        port: u32,
        /// Its parameters, each a POD object.
        params: Vec<Value>,
        /// Its information.
        info: PortUpdate,
    },
    /// `ClientNode::SetActive`: whether the node takes part in the graph.
    SetActive(bool),
}

/// `PW_CLIENT_NODE_UPDATE_PARAMS | PW_CLIENT_NODE_UPDATE_INFO`, and the
/// same of a port: both parts sent.
const PARAMS_AND_INFO: i32 = 0b11;

/// `SPA_NODE_CHANGE_MASK_FLAGS | _PROPS | _PARAMS`.
const NODE_CHANGED: i64 = 0b111;

/// `SPA_PORT_CHANGE_MASK_FLAGS | _RATE | _PROPS | _PARAMS`.
const PORT_CHANGED: i64 = 0b1111;

impl ClientNodeMethod {
    /// The method as the message to the client node `id` with
    /// `sequence`.
    #[must_use]
    pub fn message(&self, id: u32, sequence: u32) -> crate::message::Message {
        let (opcode, fields) = match self {
            Self::Update { params, info } => {
                let mut fields = vec![Value::Int(PARAMS_AND_INFO), count(params.len())];
                fields.extend(params.iter().cloned());
                let mut described = vec![
                    word(info.most_input_ports),
                    word(info.most_output_ports),
                    Value::Long(NODE_CHANGED),
                    Value::Long(info.flags.cast_signed()),
                ];
                described.extend(info.properties.fields());
                parameters(&mut described, &info.params);
                fields.push(Value::Struct(described));
                (2, fields)
            }
            Self::PortUpdate {
                direction,
                port,
                params,
                info,
            } => {
                let mut fields = vec![
                    Value::Int(direction_number(*direction)),
                    word(*port),
                    Value::Int(PARAMS_AND_INFO),
                    count(params.len()),
                ];
                fields.extend(params.iter().cloned());
                let mut described = vec![
                    Value::Long(PORT_CHANGED),
                    Value::Long(info.flags.cast_signed()),
                    // The rate, none: a video port's is its format's.
                    Value::Int(0),
                    Value::Int(1),
                ];
                described.extend(info.properties.fields());
                parameters(&mut described, &info.params);
                fields.push(Value::Struct(described));
                (3, fields)
            }
            Self::SetActive(active) => (4, vec![Value::Bool(*active)]),
        };
        crate::message::Message {
            id,
            opcode,
            sequence,
            descriptors: 0,
            payload: Value::Struct(fields),
            footer: crate::message::Footer::default(),
        }
    }
}

/// A count as the protocol carries it, an `Int`.
fn count(length: usize) -> Value {
    Value::Int(i32::try_from(length).unwrap_or(i32::MAX))
}

/// A 32-bit word as an `Int`, the same bits.
const fn word(word: u32) -> Value {
    Value::Int(word.cast_signed())
}

/// `direction`'s number (`enum spa_direction`).
const fn direction_number(direction: Direction) -> i32 {
    match direction {
        Direction::Input => 0,
        Direction::Output => 1,
    }
}

/// Each parameter's id and flags, after their count.
fn parameters(fields: &mut Vec<Value>, params: &[(u32, u32)]) {
    fields.push(count(params.len()));
    for &(id, flags) in params {
        fields.push(Value::Id(id));
        fields.push(word(flags));
    }
}

/// One block of a buffer's data as `ClientNode::PortUseBuffers` names it
/// (`struct spa_data`, its pointer an id or an offset).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DataBlock {
    /// Its type (`enum spa_data_type`): `SPA_DATA_MemPtr`, in the
    /// buffer's own memory at [`DataBlock::data`] past its start, or
    /// `SPA_DATA_MemId`, the memory of that id.
    pub kind: u32,
    /// The offset, or the memory's id, as the type says.
    pub data: u32,
    /// Its flags (`SPA_DATA_FLAG_*`).
    pub flags: u32,
    /// Where it begins within a memory of its own.
    pub map_offset: u32,
    /// How many bytes it holds at most.
    pub most_size: u32,
}

/// `SPA_DATA_MemPtr`: a block in the buffer's own memory.
pub const DATA_IN_BUFFER: u32 = 1;

/// `SPA_DATA_MemId`: a block in a memory of its own.
pub const DATA_IN_MEMORY: u32 = 4;

/// One buffer as `ClientNode::PortUseBuffers` names it: a run of a
/// memory, which holds its metadata, then a chunk per block, then the
/// blocks of [`DATA_IN_BUFFER`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Buffer {
    /// The memory's id.
    pub memory: u32,
    /// Where the run begins in it.
    pub offset: u32,
    /// How long the run is.
    pub size: u32,
    /// Each metadata's type (`enum spa_meta_type`) and size.
    pub metas: Vec<(u32, u32)>,
    /// Its blocks of data.
    pub blocks: Vec<DataBlock>,
}

/// The most buffers a port is given (`MAX_BUFFERS` of the client node).
pub const MOST_BUFFERS: usize = 64;

/// The most metadata of a buffer (`MAX_METAS`).
pub const MOST_METAS: usize = 16;

/// The most blocks of a buffer (`MAX_DATAS`).
pub const MOST_BLOCKS: usize = 64;

/// What the daemon tells a client node.
#[derive(Debug, Clone, PartialEq)]
pub enum ClientNodeEvent {
    /// `ClientNode::Transport`: the node's activation, in a memory's run,
    /// and the descriptors it is woken by (`read`) and wakes the daemon by.
    Transport {
        /// The index of the descriptor the node is woken by.
        read: i64,
        /// The index of the descriptor the daemon is woken by.
        write: i64,
        /// The activation's memory.
        memory: u32,
        /// Where it begins.
        offset: u32,
        /// How long it is.
        size: u32,
    },
    /// `ClientNode::SetParam`: a parameter of the node set.
    SetParam {
        /// The parameter.
        id: u32,
        /// Its flags.
        flags: i32,
        /// Its value, or `None` to clear it.
        param: Value,
    },
    /// `ClientNode::SetIO`: an area of the node's in a memory's run, or none.
    SetIo {
        /// The area's type (`enum spa_io_type`).
        id: u32,
        /// Its memory, [`NO_ID`] where it goes.
        memory: u32,
        /// Where it begins.
        offset: u32,
        /// How long it is.
        size: u32,
    },
    /// `ClientNode::Event`: an event for the node.
    Event(Value),
    /// `ClientNode::Command`: a command (`SPA_TYPE_COMMAND_Node`).
    Command(Value),
    /// `ClientNode::AddPort`: a port asked for.
    AddPort {
        /// Its direction.
        direction: Direction,
        /// Its id.
        port: u32,
    },
    /// `ClientNode::RemovePort`.
    RemovePort {
        /// Its direction.
        direction: Direction,
        /// Its id.
        port: u32,
    },
    /// `ClientNode::PortSetParam`: a parameter of a port set -- its format.
    PortSetParam {
        /// The port's direction.
        direction: Direction,
        /// The port's id.
        port: u32,
        /// The parameter.
        id: u32,
        /// Its flags.
        flags: i32,
        /// Its value, or `None` to clear it.
        param: Value,
    },
    /// `ClientNode::PortUseBuffers`: the buffers of a port's mix.
    PortUseBuffers {
        /// The port's direction.
        direction: Direction,
        /// The port's id.
        port: u32,
        /// The mix -- a link of the port.
        mix: u32,
        /// Their flags (`SPA_NODE_BUFFERS_FLAG_*`).
        flags: u32,
        /// The buffers; none to take them away.
        buffers: Vec<Buffer>,
    },
    /// `ClientNode::PortSetIO`: an area of a port's mix in a memory's run.
    PortSetIo {
        /// The port's direction.
        direction: Direction,
        /// The port's id.
        port: u32,
        /// The mix.
        mix: u32,
        /// The area's type.
        id: u32,
        /// Its memory, [`NO_ID`] where it goes.
        memory: u32,
        /// Where it begins.
        offset: u32,
        /// How long it is.
        size: u32,
    },
    /// `ClientNode::SetActivation`: a node to wake when this one is done,
    /// its activation in a memory's run, or -- of no memory -- one to wake
    /// no more.
    SetActivation {
        /// The node's id.
        node: u32,
        /// The index of the descriptor it is woken by; negative of none.
        signal: i64,
        /// Its activation's memory, [`NO_ID`] where it goes.
        memory: u32,
        /// Where it begins.
        offset: u32,
        /// How long it is.
        size: u32,
    },
    /// `ClientNode::PortSetMixInfo`: a mix of a port and its peer.
    PortSetMixInfo {
        /// The port's direction.
        direction: Direction,
        /// The port's id.
        port: u32,
        /// The mix.
        mix: u32,
        /// The peer's port, [`NO_ID`] where the mix goes.
        peer: u32,
    },
}

/// The name of the client node's event `opcode`, where it defines one.
pub(crate) const fn event_name(opcode: u8) -> Option<&'static str> {
    Some(match opcode {
        0 => "Transport",
        1 => "SetParam",
        2 => "SetIO",
        3 => "Event",
        4 => "Command",
        5 => "AddPort",
        6 => "RemovePort",
        7 => "PortSetParam",
        8 => "PortUseBuffers",
        9 => "PortSetIO",
        10 => "SetActivation",
        11 => "PortSetMixInfo",
        _ => return None,
    })
}

impl ClientNodeEvent {
    /// The event of `opcode` read from `fields`.
    pub(crate) fn of(opcode: u8, fields: &mut Fields<'_>) -> Result<Self, Error> {
        Ok(match opcode {
            0 => Self::Transport {
                read: fields.descriptor()?,
                write: fields.descriptor()?,
                memory: fields.word()?,
                offset: fields.word()?,
                size: fields.word()?,
            },
            1 => Self::SetParam {
                id: fields.id()?,
                flags: fields.int()?,
                param: fields.value()?,
            },
            2 => Self::SetIo {
                id: fields.id()?,
                memory: fields.word()?,
                offset: fields.word()?,
                size: fields.word()?,
            },
            3 => Self::Event(fields.value()?),
            4 => Self::Command(fields.value()?),
            5 | 6 => {
                let direction = direction(fields)?;
                let port = fields.word()?;
                if opcode == 5 {
                    // The port's properties, which a node of one port
                    // made by the client takes no new port by.
                    fields.value()?;
                    Self::AddPort { direction, port }
                } else {
                    Self::RemovePort { direction, port }
                }
            }
            7 => Self::PortSetParam {
                direction: direction(fields)?,
                port: fields.word()?,
                id: fields.id()?,
                flags: fields.int()?,
                param: fields.value()?,
            },
            8 => port_use_buffers(fields)?,
            9 => Self::PortSetIo {
                direction: direction(fields)?,
                port: fields.word()?,
                mix: fields.word()?,
                id: fields.id()?,
                memory: fields.word()?,
                offset: fields.word()?,
                size: fields.word()?,
            },
            10 => Self::SetActivation {
                node: fields.word()?,
                signal: fields.descriptor()?,
                memory: fields.word()?,
                offset: fields.word()?,
                size: fields.word()?,
            },
            // 11, the last the client node defines.
            _ => {
                let direction = direction(fields)?;
                let port = fields.word()?;
                let mix = fields.word()?;
                let peer = fields.word()?;
                Self::PortSetMixInfo {
                    direction,
                    port,
                    mix,
                    peer,
                }
            }
        })
    }
}

/// The next field, a direction's number.
fn direction(fields: &mut Fields<'_>) -> Result<Direction, Error> {
    match fields.int()? {
        0 => Ok(Direction::Input),
        1 => Ok(Direction::Output),
        _ => Err(fields.shape()),
    }
}

/// `ClientNode::PortUseBuffers`' fields: the port, the mix, and each
/// buffer's run, metadata and blocks, at most as many as the daemon's own
/// client reads.
fn port_use_buffers(fields: &mut Fields<'_>) -> Result<ClientNodeEvent, Error> {
    let direction = direction(fields)?;
    let port = fields.word()?;
    let mix = fields.word()?;
    let flags = fields.word()?;
    let count = bounded(fields, MOST_BUFFERS)?;
    let mut buffers = Vec::with_capacity(count);
    for _ in 0..count {
        let memory = fields.word()?;
        let offset = fields.word()?;
        let size = fields.word()?;
        let metas = (0..bounded(fields, MOST_METAS)?)
            .map(|_| Ok((fields.id()?, fields.word()?)))
            .collect::<Result<Vec<_>, Error>>()?;
        let blocks = (0..bounded(fields, MOST_BLOCKS)?)
            .map(|_| {
                Ok(DataBlock {
                    kind: fields.id()?,
                    data: fields.word()?,
                    flags: fields.word()?,
                    map_offset: fields.word()?,
                    most_size: fields.word()?,
                })
            })
            .collect::<Result<Vec<_>, Error>>()?;
        buffers.push(Buffer {
            memory,
            offset,
            size,
            metas,
            blocks,
        });
    }
    Ok(ClientNodeEvent::PortUseBuffers {
        direction,
        port,
        mix,
        flags,
        buffers,
    })
}

/// The next field, a count of at most `most`.
fn bounded(fields: &mut Fields<'_>, most: usize) -> Result<usize, Error> {
    match usize::try_from(fields.word()?) {
        Ok(count) if count <= most => Ok(count),
        _ => Err(fields.shape()),
    }
}

/// The interface the client node's messages are of.
pub const INTERFACE: Interface = Interface::ClientNode;

#[cfg(test)]
mod tests {
    use super::{
        Buffer, ClientNodeEvent, ClientNodeMethod, DATA_IN_BUFFER, DataBlock, MOST_BUFFERS,
        NodeUpdate, PortUpdate,
    };
    use crate::message::{Footer, Message};
    use crate::pod::{Text, Value};
    use crate::properties::Properties;
    use crate::protocol::{Direction, Error, Event, Interface};

    /// The client node's event `opcode` of `fields`, sent to proxy 3.
    fn event(opcode: u8, fields: Vec<Value>) -> Result<Event, Error> {
        let message = Message {
            id: 3,
            opcode,
            sequence: 0,
            descriptors: 0,
            payload: Value::Struct(fields),
            footer: Footer::default(),
        };
        Event::of(Interface::ClientNode, 3, &message)
    }

    fn int(value: i32) -> Value {
        Value::Int(value)
    }

    /// Verifies: REQ-PIPEWIRE-14. Technique: example. Oracle: specification.
    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "one case for each of the client node's twelve events, as its module writes it"
    )]
    fn every_event_of_the_client_node_reads_as_its_module_writes_it() {
        // Each as `protocol-native.c` of the client node module marshals it.
        let format = Value::Object(crate::pod::Object {
            kind: 0x4_0003,
            id: 4,
            properties: Vec::new(),
        });
        let dictionary = Value::Struct(vec![int(0)]);
        let cases = [
            (
                0,
                vec![Value::Fd(0), Value::Fd(1), int(5), int(64), int(4096)],
                ClientNodeEvent::Transport {
                    read: 0,
                    write: 1,
                    memory: 5,
                    offset: 64,
                    size: 4096,
                },
            ),
            (
                1,
                vec![Value::Id(2), int(0), Value::None],
                ClientNodeEvent::SetParam {
                    id: 2,
                    flags: 0,
                    param: Value::None,
                },
            ),
            (
                2,
                vec![Value::Id(8), int(-1), int(0), int(0)],
                ClientNodeEvent::SetIo {
                    id: 8,
                    memory: u32::MAX,
                    offset: 0,
                    size: 0,
                },
            ),
            (
                3,
                vec![format.clone()],
                ClientNodeEvent::Event(format.clone()),
            ),
            (
                4,
                vec![format.clone()],
                ClientNodeEvent::Command(format.clone()),
            ),
            (
                5,
                vec![int(1), int(0), dictionary.clone()],
                ClientNodeEvent::AddPort {
                    direction: Direction::Output,
                    port: 0,
                },
            ),
            (
                6,
                vec![int(0), int(2)],
                ClientNodeEvent::RemovePort {
                    direction: Direction::Input,
                    port: 2,
                },
            ),
            (
                7,
                vec![int(1), int(0), Value::Id(4), int(0), format.clone()],
                ClientNodeEvent::PortSetParam {
                    direction: Direction::Output,
                    port: 0,
                    id: 4,
                    flags: 0,
                    param: format,
                },
            ),
            (
                8,
                vec![
                    int(1),
                    int(0),
                    int(7),
                    int(0),
                    int(1),
                    // One buffer: its run, one header, one block in it.
                    int(9),
                    int(0),
                    int(8_000),
                    int(1),
                    Value::Id(1),
                    int(32),
                    int(1),
                    Value::Id(1),
                    int(48),
                    int(3),
                    int(0),
                    int(7_680),
                ],
                ClientNodeEvent::PortUseBuffers {
                    direction: Direction::Output,
                    port: 0,
                    mix: 7,
                    flags: 0,
                    buffers: vec![Buffer {
                        memory: 9,
                        offset: 0,
                        size: 8_000,
                        metas: vec![(1, 32)],
                        blocks: vec![DataBlock {
                            kind: DATA_IN_BUFFER,
                            data: 48,
                            flags: 3,
                            map_offset: 0,
                            most_size: 7_680,
                        }],
                    }],
                },
            ),
            (
                9,
                vec![
                    int(1),
                    int(0),
                    int(7),
                    Value::Id(1),
                    int(4),
                    int(128),
                    int(8),
                ],
                ClientNodeEvent::PortSetIo {
                    direction: Direction::Output,
                    port: 0,
                    mix: 7,
                    id: 1,
                    memory: 4,
                    offset: 128,
                    size: 8,
                },
            ),
            (
                10,
                vec![int(31), Value::Fd(0), int(6), int(0), int(1024)],
                ClientNodeEvent::SetActivation {
                    node: 31,
                    signal: 0,
                    memory: 6,
                    offset: 0,
                    size: 1024,
                },
            ),
            (
                11,
                vec![int(1), int(0), int(7), int(-1), dictionary],
                ClientNodeEvent::PortSetMixInfo {
                    direction: Direction::Output,
                    port: 0,
                    mix: 7,
                    peer: u32::MAX,
                },
            ),
        ];
        for (opcode, fields, expected) in cases {
            assert_eq!(
                event(opcode, fields),
                Ok(Event::ClientNode(expected)),
                "{opcode}"
            );
        }
    }

    /// Verifies: REQ-PIPEWIRE-14. Technique: partition. Oracle: specification.
    #[test]
    fn an_event_not_of_its_shape_is_refused() {
        let shape = |event: &'static str| {
            Err(Error::Shape {
                interface: "PipeWire:Interface:ClientNode",
                event,
            })
        };
        // An opcode the interface does not define.
        assert_eq!(
            event(12, Vec::new()),
            Err(Error::Opcode {
                interface: "PipeWire:Interface:ClientNode",
                opcode: 12,
            })
        );
        // A field missing, and one of another type.
        assert_eq!(event(0, vec![Value::Fd(0)]), shape("Transport"));
        assert_eq!(event(2, vec![int(1)]), shape("SetIO"));
        // A direction no port has.
        assert_eq!(event(6, vec![int(2), int(0)]), shape("RemovePort"));
        // More buffers, metadata or blocks than the daemon's client reads.
        let too_many = i32::try_from(MOST_BUFFERS + 1).expect("small");
        assert_eq!(
            event(8, vec![int(1), int(0), int(0), int(0), int(too_many)]),
            shape("PortUseBuffers")
        );
        assert_eq!(
            event(
                8,
                vec![
                    int(1),
                    int(0),
                    int(0),
                    int(0),
                    int(1),
                    int(0),
                    int(0),
                    int(0),
                    int(17)
                ]
            ),
            shape("PortUseBuffers")
        );
        assert_eq!(
            event(
                8,
                vec![
                    int(1),
                    int(0),
                    int(0),
                    int(0),
                    int(1),
                    int(0),
                    int(0),
                    int(0),
                    int(0),
                    int(65)
                ]
            ),
            shape("PortUseBuffers")
        );
        assert_eq!(
            event(8, vec![int(1), int(0), int(0), int(0), int(-1)]),
            shape("PortUseBuffers")
        );
        // A buffer's metadata, or its block, cut short.
        let buffer = |tail: &[i32]| {
            let mut fields = vec![
                int(1),
                int(0),
                int(0),
                int(0),
                int(1),
                int(0),
                int(0),
                int(0),
            ];
            fields.extend(tail.iter().map(|&value| int(value)));
            fields
        };
        assert_eq!(event(8, buffer(&[1])), shape("PortUseBuffers"));
        assert_eq!(event(8, buffer(&[0, 1])), shape("PortUseBuffers"));
    }

    /// Verifies: REQ-PIPEWIRE-14. Technique: example. Oracle: specification.
    #[test]
    fn the_methods_are_laid_out_as_the_module_reads_them() {
        let properties = Properties::new().with(
            Text::new("media.class").expect("text"),
            Text::new("Video/Source").expect("text"),
        );
        let item = |text: &str| Value::String(Text::new(text).expect("text"));
        let update = ClientNodeMethod::Update {
            params: Vec::new(),
            info: NodeUpdate {
                most_input_ports: 0,
                most_output_ports: 1,
                flags: 1,
                properties: properties.clone(),
                params: vec![(3, 2)],
            },
        }
        .message(3, 9);
        assert_eq!((update.id, update.opcode, update.sequence), (3, 2, 9));
        assert_eq!(
            update.payload,
            Value::Struct(vec![
                int(3),
                int(0),
                Value::Struct(vec![
                    int(0),
                    int(1),
                    Value::Long(7),
                    Value::Long(1),
                    int(1),
                    item("media.class"),
                    item("Video/Source"),
                    int(1),
                    Value::Id(3),
                    int(2),
                ]),
            ])
        );
        let port = ClientNodeMethod::PortUpdate {
            direction: Direction::Output,
            port: 0,
            params: vec![Value::None],
            info: PortUpdate {
                flags: 0,
                properties: Properties::new(),
                params: Vec::new(),
            },
        }
        .message(3, 10);
        assert_eq!(port.opcode, 3);
        assert_eq!(
            port.payload,
            Value::Struct(vec![
                int(1),
                int(0),
                int(3),
                int(1),
                Value::None,
                Value::Struct(vec![
                    Value::Long(15),
                    Value::Long(0),
                    int(0),
                    int(1),
                    int(0),
                    int(0),
                ]),
            ])
        );
        let active = ClientNodeMethod::SetActive(true).message(3, 11);
        assert_eq!(
            (active.opcode, active.payload),
            (4, Value::Struct(vec![Value::Bool(true)]))
        );
        let input = ClientNodeMethod::PortUpdate {
            direction: Direction::Input,
            port: 1,
            params: Vec::new(),
            info: PortUpdate {
                flags: 0,
                properties: Properties::new(),
                params: Vec::new(),
            },
        }
        .message(3, 12);
        let Value::Struct(fields) = input.payload else {
            panic!("a struct");
        };
        assert_eq!(fields[..2], [int(0), int(1)]);
    }
}
