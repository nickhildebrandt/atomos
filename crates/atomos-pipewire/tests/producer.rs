// SPDX-License-Identifier: Apache-2.0

//! The producer against a daemon of the test's own (`common::fake`), which
//! shares the node's memories and its transport as PipeWire's does, and
//! then each event of the client node the producer is handed: those
//! PipeWire's own daemon never sends a producer of one port -- a port it
//! never offered, a format it never offered, buffers laid out past their
//! memory or of other than one block -- and the states of the cycle that
//! a real graph reaches only by chance: consumers that have not taken the
//! last frame, and one that gives a buffer back while another holds it.

mod common;

use std::os::fd::{AsFd, OwnedFd};
use std::sync::atomic::Ordering;

use atomos_pipewire::client_node::{
    Buffer, ClientNodeEvent, DATA_IN_BUFFER, DATA_IN_MEMORY, DataBlock, NO_ID,
};
use atomos_pipewire::connection::Connection;
use atomos_pipewire::message::Footer;
use atomos_pipewire::param::{PixelFormat, VideoOffer};
use atomos_pipewire::pod::{Fraction, Object, Property, Rectangle, Value};
use atomos_pipewire::properties::Properties;
use atomos_pipewire::protocol::{Direction, Event};
use atomos_pipewire::stream::{
    Cycle, Error, IO_POSITION, Producer, STATUS_HAVE_DATA, STATUS_NEED_DATA,
};
use atomos_syscall::event::{EventfdFlags, eventfd};
use atomos_syscall::fs::{
    FallocateFlags, MemfdFlags, SealFlags, fallocate, fcntl_add_seals, memfd_create,
};
use atomos_syscall::mapping::SharedMapping;
use atomos_syscall_process::mapping::{AreaKind, Part};

use common::fake::{ANSWER, Fake, SOCKET, event};

/// The bytes of each memory the daemon shares.
const PAGE: usize = 4096;

/// The memories, by the ids the daemon gives them.
const ACTIVATION: u32 = 1;
const BUFFERS: u32 = 2;
const BLOCK: u32 = 3;
const AREAS: u32 = 4;

/// The node's proxy: the first id free after the core, the client and the
/// registry.
const NODE: u32 = 3;

/// `SPA_TYPE_OBJECT_Format` and `SPA_PARAM_Format`, `SPA_PARAM_EnumFormat`.
const OBJECT_FORMAT: u32 = 0x0004_0003;
const PARAM_FORMAT: u32 = 4;
const PARAM_ENUM_FORMAT: u32 = 3;
/// `SPA_TYPE_COMMAND_Node`, and its `Start`, `Pause` and `Flush`.
const COMMAND_NODE: u32 = 0x0003_0002;
const COMMAND_START: u32 = 2;
const COMMAND_PAUSE: u32 = 1;
const COMMAND_FLUSH: u32 = 5;
/// `SPA_IO_Buffers`, and `SPA_IO_Clock`, an area the port reads none of.
const IO_BUFFERS: u32 = 1;
const IO_CLOCK: u32 = 3;
/// The frame: 4 by 2 pixels of four bytes, 32 bytes.
const WIDTH: u32 = 4;
const HEIGHT: u32 = 2;
const FRAME: usize = 32;

/// A memory file of a page, all nought, sealed as PipeWire seals what it
/// shares.
#[expect(
    clippy::disallowed_methods,
    reason = "sealed as PipeWire's daemon seals what it shares, the producer's tests alone (D-20261231-1857-2)"
)]
fn memory() -> OwnedFd {
    let file = memfd_create(c"shared", MemfdFlags::ALLOW_SEALING).expect("a memory file");
    fallocate(&file, FallocateFlags::empty(), 0, 4096).expect("its room");
    fcntl_add_seals(&file, SealFlags::GROW | SealFlags::SHRINK | SealFlags::SEAL).expect("sealed");
    file
}

/// The whole of `memory` mapped, its first `words` bytes as 32-bit words:
/// what the test reads and writes of it.
fn mapped(memory: &OwnedFd, words: usize) -> SharedMapping {
    let words = Part {
        offset: 0,
        length: words,
        kind: AreaKind::Words,
    };
    SharedMapping::new(memory, 0, PAGE, true, &[words]).expect("mapped")
}

/// A property of no flags.
fn param_property(key: u32, value: Value) -> Property {
    Property {
        key,
        flags: 0,
        value,
    }
}

/// A format parameter of `properties`.
fn format(properties: Vec<Property>) -> Value {
    Value::Object(Object {
        kind: OBJECT_FORMAT,
        id: PARAM_FORMAT,
        properties,
    })
}

/// The port's parameter `id` set to `param`, as the daemon sets it.
fn set_param(id: u32, param: Value) -> ClientNodeEvent {
    ClientNodeEvent::PortSetParam {
        direction: Direction::Output,
        port: 0,
        id,
        flags: 0,
        param,
    }
}

/// The node's command `id`.
fn command(id: u32) -> ClientNodeEvent {
    ClientNodeEvent::Command(Value::Object(Object {
        kind: COMMAND_NODE,
        id,
        properties: Vec::new(),
    }))
}

/// The port's buffers set to `buffers`.
fn use_buffers(buffers: Vec<Buffer>) -> ClientNodeEvent {
    ClientNodeEvent::PortUseBuffers {
        direction: Direction::Output,
        port: 0,
        mix: 0,
        flags: 0,
        buffers,
    }
}

/// A buffer of the buffers' memory: a run of `size` bytes from `offset`,
/// with `metas` and `blocks`.
fn buffer(offset: u32, size: u32, metas: Vec<(u32, u32)>, blocks: Vec<DataBlock>) -> Buffer {
    Buffer {
        memory: BUFFERS,
        offset,
        size,
        metas,
        blocks,
    }
}

/// A block of `kind` at `data`, of at most `most_size` bytes.
const fn block(kind: u32, data: u32, most_size: u32) -> DataBlock {
    DataBlock {
        kind,
        data,
        flags: 0,
        map_offset: 0,
        most_size,
    }
}

/// The port's area `id` for the link `mix`, the run from `offset` of the
/// areas' memory.
const fn set_io(mix: u32, id: u32, offset: u32) -> ClientNodeEvent {
    ClientNodeEvent::PortSetIo {
        direction: Direction::Output,
        port: 0,
        mix,
        id,
        memory: AREAS,
        offset,
        size: 8,
    }
}

/// The area of the link of `index`: its status and its buffer's id.
fn area(areas: &SharedMapping, index: usize, status: u32, buffer: u32) {
    let at = 64 * index;
    areas
        .word(at)
        .expect("a status")
        .store(status, Ordering::SeqCst);
    areas
        .word(at + 4)
        .expect("a buffer")
        .store(buffer, Ordering::SeqCst);
}

/// The buffer the area of the link of `index` names.
fn buffer_named(areas: &SharedMapping, index: usize) -> u32 {
    areas
        .word(64 * index + 4)
        .expect("a buffer")
        .load(Ordering::SeqCst)
}

/// The daemon's script: the handshake, the node made, its memories and its
/// transport shared, then every `Sync` answered until the client closes.
fn daemon(memories: Vec<(u32, OwnedFd)>, wake: OwnedFd) -> Fake {
    Fake::serve(move |peer| {
        peer.welcome(&[]);
        assert_eq!(peer.method(0, 6)[4], Value::Int(3), "the node's id");
        peer.synchronise(Footer::default());
        for (id, file) in &memories {
            let mut shared = event(
                0,
                6,
                vec![
                    Value::Int(i32::try_from(*id).expect("small")),
                    // `SPA_DATA_MemFd`, readable and writable.
                    Value::Id(2),
                    Value::Fd(0),
                    Value::Int(3),
                ],
            );
            shared.descriptors = 1;
            peer.send_with(&shared, &[file.as_fd()]);
        }
        let mut transport = event(
            NODE,
            0,
            vec![
                Value::Fd(0),
                Value::Fd(1),
                Value::Int(i32::try_from(ACTIVATION).expect("small")),
                Value::Int(0),
                Value::Int(i32::try_from(PAGE).expect("small")),
            ],
        );
        transport.descriptors = 2;
        peer.send_with(&transport, &[wake.as_fd(), wake.as_fd()]);
        while let Some(message) = peer.next_message() {
            if (message.id, message.opcode) == (0, 2)
                && let Value::Struct(sync) = message.payload
            {
                peer.send(&event(0, 1, vec![Value::Int(0), sync[1].clone()]));
            }
        }
    })
}

/// A producer against its own fake daemon, which shared its memories, and
/// the test's own mappings of its activation and of its links' areas.
struct Stream {
    fake: Fake,
    connection: Connection,
    producer: Producer,
    activation: SharedMapping,
    areas: SharedMapping,
}

impl Stream {
    /// A producer made, its transport not yet taken.
    fn made() -> Self {
        let memories: Vec<(u32, OwnedFd)> = [ACTIVATION, BUFFERS, BLOCK, AREAS]
            .into_iter()
            .map(|id| (id, memory()))
            .collect();
        // The activation's status, and the two links' areas, 64 bytes
        // apart.
        let activation = mapped(&memories[0].1, 8);
        let areas = mapped(&memories[3].1, 128);
        let wake = eventfd(0, EventfdFlags::NONBLOCK).expect("an eventfd");
        let shared = memories
            .iter()
            .map(|(id, file)| (*id, file.try_clone().expect("a copy")))
            .collect();
        let fake = daemon(shared, wake);
        let mut connection = Connection::open(fake.directory(), SOCKET, &Properties::new(), ANSWER)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let offer = VideoOffer {
            width: WIDTH,
            height: HEIGHT,
            most_rate: Some(Fraction {
                numerator: 60,
                denominator: 1,
            }),
        };
        let producer = Producer::create(&mut connection, &Properties::new(), offer, ANSWER)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        Self {
            fake,
            connection,
            producer,
            activation,
            areas,
        }
    }

    /// A producer made, its transport taken.
    fn transported() -> Self {
        let mut stream = Self::made();
        stream.transport();
        stream
    }

    /// The transport the daemon sent taken.
    fn transport(&mut self) {
        let transport = loop {
            match self.connection.receive(ANSWER).expect("received") {
                Some(Event::ClientNode(transport)) => break transport,
                Some(_) => {}
                None => panic!("no transport in time"),
            }
        };
        self.handle(transport).expect("its transport");
    }

    /// `event` handled as the daemon sent it.
    fn handle(&mut self, event: ClientNodeEvent) -> Result<(), Error> {
        self.producer.handle(&mut self.connection, event, ANSWER)
    }

    /// One cycle, the graph's driver having triggered the node.
    fn cycle(&mut self) -> Cycle {
        // `PW_NODE_ACTIVATION_TRIGGERED`.
        self.activation
            .word(0)
            .expect("its status")
            .store(1, Ordering::SeqCst);
        self.producer.process().expect("a cycle")
    }

    /// A frame of `value` written into the next free buffer: whether it
    /// was.
    fn write(&mut self, value: u8) -> bool {
        self.producer
            .write_frame(|block, at, _| block.write(at, &[value; FRAME]))
            .expect("written or not")
    }

    /// The format chosen, the three buffers of [`buffers`] given, both
    /// links' areas set, and the node started.
    fn streaming(&mut self) {
        let chosen = format(vec![
            param_property(1, Value::Id(2)),
            param_property(2, Value::Id(1)),
            param_property(0x0002_0001, Value::Id(PixelFormat::Rgbx.number())),
            param_property(
                0x0002_0003,
                Value::Rectangle(Rectangle {
                    width: WIDTH,
                    height: HEIGHT,
                }),
            ),
        ]);
        self.handle(set_param(PARAM_FORMAT, chosen))
            .expect("the format");
        assert_eq!(
            self.producer.format().and_then(|format| format.size()),
            Some(32)
        );
        self.handle(use_buffers(buffers())).expect("its buffers");
        self.handle(set_io(0, IO_CLOCK, 0))
            .expect("an area it reads none of");
        self.handle(set_io(0, IO_BUFFERS, 0))
            .expect("the first link's area");
        self.handle(set_io(1, IO_BUFFERS, 64))
            .expect("the second link's area");
        let gone = ClientNodeEvent::PortSetMixInfo {
            direction: Direction::Output,
            port: 0,
            mix: 5,
            peer: NO_ID,
        };
        self.handle(gone).expect("a link gone that had no area");
        let taken = ClientNodeEvent::PortSetIo {
            direction: Direction::Output,
            port: 0,
            mix: 6,
            id: IO_BUFFERS,
            memory: NO_ID,
            offset: 0,
            size: 0,
        };
        self.handle(taken).expect("an area taken away");
        self.handle(command(COMMAND_START)).expect("started");
        assert!(self.producer.is_streaming());
    }

    /// The producer and its connection gone, the daemon's script ended.
    fn end(self) {
        drop(self.producer);
        drop(self.connection);
        self.fake.ended();
    }
}

/// Three buffers: one with a header and its block in its run, one with
/// other metadata and its block in a memory of its own, and one whose
/// block is too small for the frame.
fn buffers() -> Vec<Buffer> {
    vec![
        buffer(0, 128, vec![(1, 32)], vec![block(DATA_IN_BUFFER, 64, 64)]),
        buffer(
            1024,
            64,
            vec![(2, 16)],
            vec![DataBlock {
                kind: DATA_IN_MEMORY,
                data: BLOCK,
                flags: 0,
                map_offset: 0,
                most_size: 64,
            }],
        ),
        buffer(2048, 64, Vec::new(), vec![block(DATA_IN_BUFFER, 16, 8)]),
    ]
}

/// Verifies: REQ-PIPEWIRE-15. Technique: state-transition -- before its
/// transport, and before the graph triggered it. Oracle: specification
/// (`impl-node.c`): no cycle is the node's, no frame has a format, and
/// what the node does not follow -- no driver's position, a command of
/// none or one it does not take -- changes nothing.
#[test]
fn a_producer_runs_no_cycle_before_its_transport_or_its_trigger() {
    let mut stream = Stream::made();
    assert_eq!(stream.producer.process().ok(), Some(Cycle::default()));
    assert!(!stream.write(1));
    // Its node not yet a global of the graph: the daemon never said which.
    assert_eq!(stream.connection.global_of(stream.producer.node()), None);
    stream.transport();
    assert_eq!(stream.producer.process().ok(), Some(Cycle::default()));
    let position = ClientNodeEvent::SetIo {
        id: IO_POSITION,
        memory: NO_ID,
        offset: 0,
        size: 0,
    };
    stream.handle(position).expect("no position");
    stream
        .handle(ClientNodeEvent::Command(Value::None))
        .expect("no command");
    stream
        .handle(command(COMMAND_FLUSH))
        .expect("a command it does not follow");
    assert_eq!(stream.producer.process().ok(), Some(Cycle::default()));
    stream.end();
}

/// Verifies: REQ-PIPEWIRE-15. Technique: partition -- another port, a port
/// added, another parameter, no format, each format not offered, and
/// buffers the daemon never lays out. Oracle: specification
/// (`client-node.c`, `stream.c`).
#[test]
fn what_the_port_never_offered_is_refused() {
    let mut stream = Stream::transported();
    let input = ClientNodeEvent::PortSetParam {
        direction: Direction::Input,
        port: 0,
        id: PARAM_FORMAT,
        flags: 0,
        param: Value::None,
    };
    assert!(matches!(stream.handle(input), Err(Error::Unknown(_))));
    let added = ClientNodeEvent::AddPort {
        direction: Direction::Output,
        port: 1,
    };
    assert!(matches!(stream.handle(added), Err(Error::Unknown(_))));
    stream
        .handle(set_param(PARAM_ENUM_FORMAT, Value::None))
        .expect("not the format");
    stream
        .handle(set_param(PARAM_FORMAT, Value::None))
        .expect("no format");
    assert_eq!(stream.producer.format(), None);
    let video = param_property(1, Value::Id(2));
    let raw = param_property(2, Value::Id(1));
    for refused in [
        Value::Int(1),
        format(vec![param_property(1, Value::Id(1))]),
        format(vec![video.clone(), param_property(2, Value::Id(2))]),
        format(vec![
            video,
            raw,
            param_property(0x0002_0001, Value::Int(1)),
            param_property(0x0002_0003, Value::Int(1)),
        ]),
    ] {
        assert!(
            matches!(
                stream.handle(set_param(PARAM_FORMAT, refused)),
                Err(Error::Format(_))
            ),
            "a format never offered"
        );
    }
    // Buffers of two blocks, of a block of another memory type, and one
    // laid out past its run.
    for refused in [
        buffer(
            0,
            128,
            Vec::new(),
            vec![block(DATA_IN_BUFFER, 16, 32), block(DATA_IN_BUFFER, 48, 32)],
        ),
        buffer(0, 128, Vec::new(), vec![block(3, 16, 32)]),
        buffer(0, 64, Vec::new(), vec![block(DATA_IN_BUFFER, 60, 64)]),
    ] {
        assert!(
            matches!(
                stream.handle(use_buffers(vec![refused])),
                Err(Error::Unknown(_))
            ),
            "a buffer the daemon never laid out"
        );
    }
    stream.end();
}

/// Verifies: REQ-PIPEWIRE-15. Technique: state-transition -- consumers
/// that have not taken the last frame, both taking it, one giving it back
/// while the other holds it, and a buffer too small. Oracle:
/// specification (`stream.c`, `impl-port.c`): a frame waits until a
/// consumer takes it, a buffer is free once every link gave it back, and
/// one too small for the frame takes none.
#[test]
fn the_newest_frame_waits_for_its_consumers_and_its_buffer_for_every_link() {
    let mut stream = Stream::transported();
    stream.streaming();
    // Two frames before a cycle: the second, in the next buffer, takes the
    // first's place.
    assert!(stream.write(1));
    assert!(stream.write(2));
    // Both consumers still hold the last frame: nothing is handed on, and
    // the frame waits.
    area(&stream.areas, 0, STATUS_HAVE_DATA, 0);
    area(&stream.areas, 1, STATUS_HAVE_DATA, 0);
    let waited = stream.cycle();
    assert_eq!((waited.ran, waited.handed, waited.returned), (true, 0, 0));
    // Both took theirs: the frame, in the second buffer, handed to both.
    area(&stream.areas, 0, STATUS_NEED_DATA, NO_ID);
    area(&stream.areas, 1, STATUS_NEED_DATA, NO_ID);
    let handed = stream.cycle();
    assert_eq!((handed.handed, handed.returned), (2, 0));
    assert_eq!(
        (
            buffer_named(&stream.areas, 0),
            buffer_named(&stream.areas, 1)
        ),
        (1, 1)
    );
    // The first gives it back while the second holds it: still held.
    area(&stream.areas, 0, STATUS_NEED_DATA, 1);
    let returned = stream.cycle();
    assert_eq!((returned.handed, returned.returned), (0, 1));
    // The next buffer in turn is too small for the frame: none written.
    assert!(!stream.write(3));
    // Paused: out of the graph's cycles.
    stream.handle(command(COMMAND_PAUSE)).expect("paused");
    assert!(!stream.producer.is_streaming());
    stream.end();
}
