// SPDX-License-Identifier: Apache-2.0

//! A video stream the client produces: one client node with one output
//! port ([`crate::client_node`]), which offers raw video of one size, is
//! told its format and given buffers in shared memory, and puts a frame
//! into the graph each time the graph's driver wakes it and a new one is
//! there -- the producer's half of a stream of PipeWire's own client
//! library (`pw_stream`, `PW_DIRECTION_OUTPUT`), as a follower of the
//! graph's driver.
//!
//! **The cycle.** The daemon wakes the node through its transport's
//! eventfd. The node finds its activation triggered and marks it awake,
//! takes back the buffer each consumer is done with -- the one its area
//! names once it no longer says it has data -- and hands on the newest
//! frame where there is one, marks itself finished, and counts down each
//! node it is to wake, waking each whose count reached nought
//! (`impl-node.c`'s `process_node`, `private.h`'s `trigger_target_v1`):
//! that is how the graph goes on without the daemon. A cycle with no new
//! frame hands nothing on: a consumer gets frames only as they change.
//!
//! **The buffers.** The daemon makes them as the port's `Buffers`
//! parameter asks -- one block each, of the frame's size, in shared memory
//! (`SPA_DATA_MemFd`) -- and names each by a run of a memory it shares
//! ([`crate::connection::Memory`]): the metadata first, then a chunk per
//! block, which says what of the block holds the frame, then the block.
//! A frame is written into a buffer no consumer holds and no cycle has
//! handed on; a newer one written before the next cycle takes its place,
//! and the older buffer is free again. Every link of the port (a mix)
//! has buffers and an area of its own.
//!
//! **What is shared** is read and written through
//! [`atomos_syscall::mapping::SharedMapping`] alone, each run laid out as
//! the protocol lays it out ([`Laid`]): the words the daemon and the other
//! nodes change are changed atomically, as they change them, each in an
//! area of its size, and bytes are copied only into a buffer this node
//! holds, an area of bytes -- no byte of a run reached in two sizes.
//!
//! **The orderings of both sides.** Every word this node touches it
//! touches with [`Ordering::SeqCst`]. PipeWire's side, as PipeWire 1.4.2
//! writes it, is one of two kinds:
//!
//! - its `SPA_ATOMIC_*` macros (`spa/include/spa/utils/atomic.h`), each
//!   of which is `__ATOMIC_SEQ_CST`: the activation's `status`
//!   (`SPA_ATOMIC_CAS`, `SPA_ATOMIC_STORE`, `SPA_ATOMIC_XCHG`,
//!   `SPA_ATOMIC_LOAD` in `impl-node.c`) and its `state[0].pending`
//!   (`SPA_ATOMIC_DEC` in `private.h`'s `trigger_target_v1`);
//! - a plain store or load, for the words a node owns for one half of
//!   the cycle alone: the activation's `client_version`, `server_version`,
//!   `active_driver_id`, `state[0].status`, `signal_time`, `awake_time`
//!   and `finish_time` (`impl-node.c`, `remote-node.c`), and an io area's
//!   `status` and `buffer_id` (`spa/include/spa/node/io.h`'s
//!   `spa_io_buffers`, written by `stream.c` and `impl-port.c`). The
//!   half is handed over by the sequentially consistent `status` and
//!   `pending` words and the eventfd, so the plain access never races
//!   with this node's.
//!
//! Each use below names its word's kind.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::Write as _;
use std::os::fd::{AsFd, BorrowedFd};
use std::sync::atomic::Ordering;
use std::time::Duration;

use atomos_syscall::mapping::SharedMapping;
use atomos_syscall::time::{ClockId, clock_gettime};
use atomos_syscall_process::Errno;
use atomos_syscall_process::mapping::{AreaKind, Part};

use crate::client_node::{
    self, Buffer, ClientNodeEvent, ClientNodeMethod, DATA_IN_BUFFER, DATA_IN_MEMORY, NodeUpdate,
    PortUpdate,
};
use crate::connection::{self, Connection, NodeProxy};
use crate::param::{
    HEADER_SIZE, META_HEADER, NodeCommand, ParamId, VideoFormat, VideoOffer, buffers, header_meta,
};
use crate::pod::Value;
use crate::properties::Properties;
use crate::protocol::{Direction, ParamInfo};

/// Why the stream failed.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The connection failed.
    #[error("the connection to the daemon failed")]
    Connection(#[from] connection::Error),
    /// Memory the daemon named could not be mapped or reached.
    #[error("the memory the daemon shares could not be reached")]
    Memory(#[source] Errno),
    /// The daemon named memory it never shared, or a descriptor it did not
    /// send.
    #[error("the daemon named memory or a descriptor it never sent")]
    Unshared,
    /// The daemon named a part of the node it never asked for or was told
    /// of: another port, a buffer of another layout.
    #[error("the daemon named a part of the node that does not exist: {0}")]
    Unknown(&'static str),
    /// A format the port never offered: the parameter, as it came.
    #[error("the daemon chose a format the port never offered: {0:?}")]
    Format(Box<Value>),
    /// A node to wake could not be woken.
    #[error("a node to wake could not be woken")]
    Wake(#[source] std::io::Error),
    /// A frame of no pixels, or wider or higher than [`MOST_SIDE`], offered.
    #[error("a frame of {width}x{height} pixels cannot be streamed: from 1 to {MOST_SIDE} a side")]
    Size {
        /// Its width.
        width: u32,
        /// Its height.
        height: u32,
    },
}

/// The widest and the highest frame a stream carries, in pixels: four
/// times the widest screen sold, and so a frame of at most 1 GiB, whose
/// bytes a 32-bit size counts as SPA's buffers do (`spa_chunk`).
pub const MOST_SIDE: u32 = 16_384;

/// `SPA_IO_Buffers`: the area a mix's buffers are exchanged through
/// (`struct spa_io_buffers`: a status and a buffer's id).
pub const IO_BUFFERS: u32 = 1;

/// `SPA_STATUS_HAVE_DATA`: the area holds a buffer for the consumer.
pub const STATUS_HAVE_DATA: u32 = 1 << 1;
/// `SPA_STATUS_NEED_DATA`.
pub const STATUS_NEED_DATA: u32 = 1;

/// The buffers asked for: the default, the fewest and the most. Two are
/// the least that let a frame be written while one is shown; more let a
/// consumer hold some (Mutter asks up to 16).
const BUFFERS_ASKED: [i32; 3] = [4, 2, 16];

/// The rows' alignment asked of a block.
const ALIGN: i32 = 16;

/// The words of a node's activation (`struct pw_node_activation`,
/// `private.h` of PipeWire 1.4) this node reads and writes, by offset.
mod activation {
    /// `status`: not triggered, triggered, awake, finished, inactive.
    pub(super) const STATUS: usize = 0;
    /// `state[0].status`: what the node's processing returned.
    pub(super) const STATE_STATUS: usize = 8;
    /// `state[0].required`: how many nodes the node waits for each cycle.
    pub(super) const STATE_REQUIRED: usize = 12;
    /// `state[0].pending`: how many nodes the node still waits for.
    pub(super) const STATE_PENDING: usize = 16;
    /// `signal_time`: when the node was woken, in nanoseconds of
    /// `CLOCK_MONOTONIC`.
    pub(super) const SIGNAL_TIME: usize = 32;
    /// `awake_time`: when it began its processing, as `signal_time`.
    pub(super) const AWAKE_TIME: usize = 40;
    /// `finish_time`: when it finished, as `signal_time`.
    pub(super) const FINISH_TIME: usize = 48;
    /// `client_version`: the activation's version the client speaks.
    pub(super) const CLIENT_VERSION: usize = 540;
    /// `server_version`: the activation's version the daemon speaks.
    pub(super) const SERVER_VERSION: usize = 544;
    /// `active_driver_id`: the driver the node follows now, which the
    /// driver triggers it only for.
    pub(super) const ACTIVE_DRIVER_ID: usize = 548;
    /// The least of an activation this node reads.
    pub(super) const LEAST: usize = 552;
    /// How the words this node reads lie: the status and the two states'
    /// words, the three times, and the versions and the driver's id --
    /// 32-bit words, 64-bit words, 32-bit words.
    pub(super) const LAYOUT: [super::Part; 3] = [
        super::part(STATUS, SIGNAL_TIME, super::AreaKind::Words),
        super::part(
            SIGNAL_TIME,
            FINISH_TIME + 8 - SIGNAL_TIME,
            super::AreaKind::Longs,
        ),
        super::part(
            CLIENT_VERSION,
            LEAST - CLIENT_VERSION,
            super::AreaKind::Words,
        ),
    ];
    /// `position.clock.id` of the position the driver shares
    /// (`struct spa_io_position`, its clock first): the driver's id.
    pub(super) const CLOCK_ID: usize = 4;

    /// `PW_NODE_ACTIVATION_NOT_TRIGGERED`: waiting to be woken.
    pub(super) const NOT_TRIGGERED: u32 = 0;
    /// `PW_NODE_ACTIVATION_TRIGGERED`: woken, not yet processing.
    pub(super) const TRIGGERED: u32 = 1;
    /// `PW_NODE_ACTIVATION_AWAKE`: processing.
    pub(super) const AWAKE: u32 = 2;
    /// `PW_NODE_ACTIVATION_FINISHED`: done with the cycle.
    pub(super) const FINISHED: u32 = 3;
    /// `PW_NODE_ACTIVATION_INACTIVE`: out of the graph's cycles.
    pub(super) const INACTIVE: u32 = 4;

    /// `PW_VERSION_NODE_ACTIVATION`: the activation's version this node
    /// speaks, which wakes a node only from not triggered.
    pub(super) const VERSION: u32 = 1;
}

/// Where a buffer stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Held {
    /// Free: a frame may be written into it.
    Free,
    /// Holding the newest frame, not yet handed on.
    Ready,
    /// Handed on to this many links, each of whose consumers holds it
    /// until it gives it back.
    Queued(usize),
}

/// One buffer of the port, mapped.
#[derive(Debug)]
struct Slot {
    /// The buffer's run: its metadata and chunk, and its block where the
    /// block lies in it.
    run: SharedMapping,
    /// Its block's own memory, where the block lies in one of its own.
    own: Option<SharedMapping>,
    /// Where the block begins in the run, or in its own memory.
    data: usize,
    /// How many bytes the block holds.
    most_size: usize,
    /// Where the chunk lies in the run.
    chunk: usize,
    /// Where the header lies in the run, where it has one.
    header: Option<usize>,
    /// Where it stands.
    held: Held,
}

impl Slot {
    /// The memory the block lies in.
    fn block(&self) -> &SharedMapping {
        self.own.as_ref().unwrap_or(&self.run)
    }
}

/// A node the stream wakes when it is done.
#[derive(Debug)]
struct Peer {
    /// Its activation.
    activation: SharedMapping,
    /// The eventfd it is woken by.
    signal: File,
}

/// A client node's place in the graph's cycle: its activation, the
/// eventfd the graph wakes it by, and the nodes it wakes when it is done --
/// what every node of a client runs its cycle by, whatever it carries.
#[derive(Debug, Default)]
pub struct Activation {
    /// The node's activation, and the eventfd it is woken by.
    own: Option<(SharedMapping, File)>,
    /// The nodes to wake, by id.
    peers: BTreeMap<u32, Peer>,
    /// The driver's position (`SPA_IO_Position`), once it is shared.
    position: Option<SharedMapping>,
}

/// `SPA_IO_Position`: the driver's position, which names the driver.
pub const IO_POSITION: u32 = 7;

/// How a run of shared memory is laid out, in the protocol's own offsets:
/// what [`shared_run`] splits it into, each byte reached in one size.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Laid {
    /// A node's activation (`struct pw_node_activation`): its status and
    /// states, its times and its versions and driver, as this node reads
    /// them.
    Activation,
    /// A link's area (`struct spa_io_buffers`): a status and a buffer's
    /// id, 32-bit words.
    Io,
    /// The driver's position (`struct spa_io_position`): its clock's flags
    /// and id first, 32-bit words, the rest read by nothing.
    Position,
    /// A buffer's run or its block: bytes alone, copied in and out.
    Bytes,
}

/// A part of `length` bytes from `offset`, reached as `kind`.
const fn part(offset: usize, length: usize, kind: AreaKind) -> Part {
    Part {
        offset,
        length,
        kind,
    }
}

/// The two words an io area of buffers and a position's clock begin with.
const TWO_WORDS: [Part; 1] = [part(0, 8, AreaKind::Words)];

impl Activation {
    /// The eventfd the graph wakes the node by, once the daemon gave it:
    /// readable when a cycle is the node's to run.
    #[must_use]
    pub fn wake(&self) -> Option<BorrowedFd<'_>> {
        self.own.as_ref().map(|(_, wake)| wake.as_fd())
    }

    /// The node's transport taken (`ClientNode::Transport`): its
    /// activation, in the run of a memory the event names, said to be of
    /// this client's version, and its eventfd, the event's descriptor
    /// `read`.
    ///
    /// # Errors
    ///
    /// [`Error`] where the memory or the descriptor was never shared, or
    /// the run is too short for an activation.
    pub fn transport(
        &mut self,
        connection: &mut Connection,
        read: i64,
        (memory, offset, size): (u32, u32, u32),
    ) -> Result<(), Error> {
        let activation = activation_run(connection, memory, offset, size)?;
        let wake = File::from(connection.descriptor(read).ok_or(Error::Unshared)?);
        // Ours SeqCst; PipeWire's a plain load and store of a word it
        // reads only before it schedules the node (`impl-node.c`).
        activation
            .word(activation::CLIENT_VERSION)
            .map_err(Error::Memory)?
            .store(activation::VERSION, Ordering::SeqCst);
        self.own = Some((activation, wake));
        self.follow()
    }

    /// The driver's position taken (`ClientNode::SetIO` of
    /// [`IO_POSITION`]), or -- of no memory -- gone: the node follows the
    /// driver it names. The daemon leaves saying so to a client of the
    /// activation's version 1 (`impl-node.c`'s `pw_impl_node_set_io`), and
    /// a driver triggers no node that does not say it follows it.
    ///
    /// # Errors
    ///
    /// [`Error`] where the memory was never shared or cannot be mapped.
    pub fn position(
        &mut self,
        connection: &Connection,
        (memory, offset, size): (u32, u32, u32),
    ) -> Result<(), Error> {
        self.position = if memory == client_node::NO_ID {
            None
        } else {
            Some(shared_run(
                connection,
                memory,
                offset,
                size,
                Laid::Position,
            )?)
        };
        self.follow()
    }

    /// The driver the position names said to be the one the node follows.
    fn follow(&self) -> Result<(), Error> {
        let (Some((activation, _)), Some(position)) = (&self.own, &self.position) else {
            return Ok(());
        };
        // The daemon's driver writes its position while the node reads it
        // -- the graph may move the node to another driver at any cycle --
        // so its id is loaded as the word it is, never copied as bytes
        // another process may be writing (`Mapping::read` copies only a
        // region no other process writes meanwhile). Ours SeqCst; PipeWire's
        // a plain store into the driver's shared `spa_io_position`.
        let clock = position
            .word(activation::CLOCK_ID)
            .map_err(Error::Memory)?
            .load(Ordering::SeqCst);
        // Ours SeqCst; PipeWire's a plain load, in the driver's half of the
        // cycle (`impl-node.c`'s `node_ready`).
        activation
            .word(activation::ACTIVE_DRIVER_ID)
            .map_err(Error::Memory)?
            .store(clock, Ordering::SeqCst);
        Ok(())
    }

    /// A node to wake set or -- of no memory -- taken away
    /// (`ClientNode::SetActivation`).
    ///
    /// # Errors
    ///
    /// As [`Activation::transport`].
    pub fn peer(
        &mut self,
        connection: &mut Connection,
        node: u32,
        signal: i64,
        (memory, offset, size): (u32, u32, u32),
    ) -> Result<(), Error> {
        if memory == client_node::NO_ID {
            self.peers.remove(&node);
            return Ok(());
        }
        let activation = activation_run(connection, memory, offset, size)?;
        let signal = File::from(connection.descriptor(signal).ok_or(Error::Unshared)?);
        self.peers.insert(node, Peer { activation, signal });
        Ok(())
    }

    /// The node's status in the cycle now (`PW_NODE_ACTIVATION_*`: not
    /// triggered, triggered, awake, finished, inactive) and how many of the
    /// nodes it waits for are still to finish, of how many: what a stalled
    /// cycle is said by.
    #[must_use]
    pub fn status(&self) -> Option<(u32, u32, u32)> {
        let (activation, _) = self.own.as_ref()?;
        // Ours SeqCst loads; PipeWire's `SPA_ATOMIC_*`, SeqCst
        // (`atomic.h`), on `status` and `pending`, and a plain store of
        // `required`, made before the node is scheduled.
        let word = |at| {
            activation
                .word(at)
                .map(|word| word.load(Ordering::SeqCst))
                .ok()
        };
        Some((
            word(activation::STATUS)?,
            word(activation::STATE_PENDING)?,
            word(activation::STATE_REQUIRED)?,
        ))
    }

    /// How many nodes it wakes when it is done.
    #[must_use]
    pub fn peers(&self) -> usize {
        self.peers.len()
    }

    /// The node taken into the graph's cycles, as the graph starts it: its
    /// status finished, so that the driver's next cycle triggers it --
    /// the client's part since the activation's version 1, which the
    /// daemon leaves to it (`impl-node.c`'s `do_node_prepare`).
    ///
    /// # Errors
    ///
    /// [`Error::Memory`] where the activation fails.
    pub fn start(&self) -> Result<(), Error> {
        let Some((activation, _)) = &self.own else {
            return Ok(());
        };
        // Ours SeqCst; PipeWire's `SPA_ATOMIC_STORE`, SeqCst (`atomic.h`;
        // `impl-node.c`'s `do_node_prepare`).
        activation
            .word(activation::STATUS)
            .map_err(Error::Memory)?
            .store(activation::FINISHED, Ordering::SeqCst);
        Ok(())
    }

    /// The node taken out of the graph's cycles, as the graph pauses or
    /// suspends it: its status inactive, and -- where a cycle waits for it,
    /// not yet finished -- the nodes it wakes woken all the same, so that
    /// the graph goes on without it (`do_node_unprepare`).
    ///
    /// # Errors
    ///
    /// As [`Activation::finish`].
    pub fn stop(&self) -> Result<(), Error> {
        let Some((activation, _)) = &self.own else {
            return Ok(());
        };
        // Ours SeqCst; PipeWire's `SPA_ATOMIC_XCHG`, SeqCst (`atomic.h`;
        // `impl-node.c`'s `do_node_unprepare`).
        let before = activation
            .word(activation::STATUS)
            .map_err(Error::Memory)?
            .swap(activation::INACTIVE, Ordering::SeqCst);
        if before <= activation::AWAKE {
            let now = monotonic();
            for peer in self.peers.values() {
                trigger(peer, now)?;
            }
        }
        Ok(())
    }

    /// A cycle begun, once the node's eventfd is readable: its count
    /// read, and the node marked awake where the graph triggered it --
    /// whether the cycle is the node's to run.
    ///
    /// # Errors
    ///
    /// [`Error::Memory`] where the eventfd or the activation fail.
    pub fn begin(&self) -> Result<bool, Error> {
        let Some((activation, wake)) = &self.own else {
            return Ok(false);
        };
        let mut count = [0_u8; 8];
        match atomos_syscall::io::read(wake, &mut count) {
            Ok(_) | Err(Errno::AGAIN) => {}
            Err(error) => return Err(Error::Memory(error)),
        }
        // Ours SeqCst both ways; PipeWire's `SPA_ATOMIC_CAS`, SeqCst both
        // ways (`atomic.h`; `impl-node.c`'s `process_node`).
        let status = activation.word(activation::STATUS).map_err(Error::Memory)?;
        if status
            .compare_exchange(
                activation::TRIGGERED,
                activation::AWAKE,
                Ordering::SeqCst,
                Ordering::SeqCst,
            )
            .is_err()
        {
            return Ok(false);
        }
        // Ours SeqCst; PipeWire's a plain store and load, in the node's own
        // half of the cycle (`process_node`, `calculate_stats`).
        activation
            .long(activation::AWAKE_TIME)
            .map_err(Error::Memory)?
            .store(monotonic(), Ordering::SeqCst);
        Ok(true)
    }

    /// The cycle ended with `status` (`SPA_STATUS_*`): the node marked
    /// finished, and each node it wakes counted down, and woken where it
    /// waits for nothing more.
    ///
    /// # Errors
    ///
    /// [`Error::Memory`] where an activation fails, and [`Error::Wake`]
    /// where a node could not be woken.
    pub fn finish(&self, status: u32) -> Result<(), Error> {
        let Some((activation, _)) = &self.own else {
            return Ok(());
        };
        // `state[0].status`: ours SeqCst; PipeWire's a plain store and
        // load, in the node's own half (`process_node`, `client-node.c`).
        activation
            .word(activation::STATE_STATUS)
            .map_err(Error::Memory)?
            .store(status, Ordering::SeqCst);
        // Ours SeqCst both ways; PipeWire's `SPA_ATOMIC_CAS` and
        // `SPA_ATOMIC_LOAD`, SeqCst (`atomic.h`; `process_node`).
        let finished = activation
            .word(activation::STATUS)
            .map_err(Error::Memory)?
            .compare_exchange(
                activation::AWAKE,
                activation::FINISHED,
                Ordering::SeqCst,
                Ordering::SeqCst,
            )
            .is_ok();
        let now = monotonic();
        // Ours SeqCst; PipeWire's a plain store and load, as `awake_time`.
        activation
            .long(activation::FINISH_TIME)
            .map_err(Error::Memory)?
            .store(now, Ordering::SeqCst);
        if finished {
            for peer in self.peers.values() {
                trigger(peer, now)?;
            }
        }
        Ok(())
    }
}

/// The activation in the run of `memory`, mapped, where the run holds one.
fn activation_run(
    connection: &Connection,
    memory: u32,
    offset: u32,
    size: u32,
) -> Result<SharedMapping, Error> {
    long_enough(size)?;
    shared_run(connection, memory, offset, size, Laid::Activation)
}

/// Whether a run of `size` bytes is long enough to hold an activation.
fn long_enough(size: u32) -> Result<(), Error> {
    if usize::try_from(size).is_ok_and(|size| size >= activation::LEAST) {
        Ok(())
    } else {
        Err(Error::Unknown("an activation too short"))
    }
}

/// What a cycle did.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Cycle {
    /// Whether the cycle was the node's to run: woken while triggered.
    pub ran: bool,
    /// How many links a new frame was handed on to.
    pub handed: usize,
    /// How many buffers consumers gave back.
    pub returned: usize,
}

/// A video stream the client produces.
#[derive(Debug)]
pub struct Producer {
    /// The client node.
    node: NodeProxy,
    /// What it offers.
    offer: VideoOffer,
    /// The format chosen, once it is.
    format: Option<VideoFormat>,
    /// Its place in the graph's cycle.
    activation: Activation,
    /// The port's buffers, which every link of it shares.
    slots: Vec<Slot>,
    /// Where the search for a free buffer begins: the one after the last
    /// written, so that the buffers are written in turn.
    next_slot: usize,
    /// The area of each link of the port (`struct spa_io_buffers`: a
    /// status and a buffer's id), by the link's mix.
    areas: BTreeMap<u32, SharedMapping>,
    /// Whether the graph started the node.
    started: bool,
    /// The frames written, the next one's sequence.
    frames: u64,
}

impl Producer {
    /// A video stream of `offer` made on `connection` -- a client node of
    /// `properties` with its one output port, active -- within `within`.
    /// Its node takes part in the graph once a consumer is linked to its
    /// port; its events then come through [`Connection::receive`], each
    /// for [`Producer::handle`].
    ///
    /// # Errors
    ///
    /// [`Error::Connection`] where the node could not be made or told.
    pub fn create(
        connection: &mut Connection,
        properties: &Properties,
        offer: VideoOffer,
        within: Duration,
    ) -> Result<Self, Error> {
        if !(1..=MOST_SIDE).contains(&offer.width) || !(1..=MOST_SIDE).contains(&offer.height) {
            return Err(Error::Size {
                width: offer.width,
                height: offer.height,
            });
        }
        let node = connection.create_client_node(properties, within)?;
        let producer = Self {
            node,
            offer,
            format: None,
            activation: Activation::default(),
            slots: Vec::new(),
            areas: BTreeMap::new(),
            started: false,
            frames: 0,
            next_slot: 0,
        };
        connection.send_client_node(
            &producer.node,
            &ClientNodeMethod::Update {
                params: Vec::new(),
                info: NodeUpdate {
                    most_input_ports: 0,
                    most_output_ports: 1,
                    // `SPA_NODE_FLAG_RT`: processed when woken, at once.
                    flags: 1,
                    properties: properties.clone(),
                    params: Vec::new(),
                },
            },
            within,
        )?;
        producer.update_port(connection, within)?;
        connection.send_client_node(&producer.node, &ClientNodeMethod::SetActive(true), within)?;
        Ok(producer)
    }

    /// The client node's proxy.
    #[must_use]
    pub const fn node(&self) -> &NodeProxy {
        &self.node
    }

    /// The format chosen, once it is.
    #[must_use]
    pub const fn format(&self) -> Option<VideoFormat> {
        self.format
    }

    /// Whether a frame written now reaches a consumer: the format chosen,
    /// the graph started, and a mix with buffers.
    #[must_use]
    pub fn is_streaming(&self) -> bool {
        self.format.is_some() && self.started && !self.slots.is_empty() && !self.areas.is_empty()
    }

    /// The eventfd the graph wakes the node by, once the daemon gave it:
    /// readable when [`Producer::process`] is to run.
    #[must_use]
    pub fn wake(&self) -> Option<BorrowedFd<'_>> {
        self.activation.wake()
    }

    /// Its place in the graph's cycle.
    #[must_use]
    pub const fn activation(&self) -> &Activation {
        &self.activation
    }

    /// The port's parameters and information sent: what it offers, and
    /// once a format is chosen, the buffers and metadata it asks for.
    fn update_port(&self, connection: &mut Connection, within: Duration) -> Result<(), Error> {
        let mut params = vec![self.offer.value()];
        let info = |id: ParamId, flags| ParamInfo {
            id: id.number(),
            flags,
        };
        let mut infos = vec![
            info(ParamId::EnumFormat, ParamInfo::READ),
            info(ParamId::Meta, ParamInfo::READ),
        ];
        if let Some(format) = self.format {
            params.push(format.value());
            // A format the port took is of the offer's size, whose frame
            // counts its bytes in 32 bits (`MOST_SIDE`).
            params.extend(buffers(&format, BUFFERS_ASKED, ALIGN));
            infos.push(info(ParamId::Buffers, ParamInfo::READ));
        }
        params.push(header_meta());
        infos.push(info(ParamId::Format, ParamInfo::READWRITE));
        connection.send_client_node(
            &self.node,
            &ClientNodeMethod::PortUpdate {
                direction: Direction::Output,
                port: 0,
                params,
                info: PortUpdate {
                    flags: 0,
                    properties: Properties::new(),
                    params: infos,
                },
            },
            within,
        )?;
        Ok(())
    }

    /// One event of the client node handled: what it sets taken in, and
    /// what it asks answered on `connection` within `within`.
    ///
    /// # Errors
    ///
    /// [`Error`] where it names what the daemon never shared, offers what
    /// the port never offered, or memory cannot be mapped -- the stream is
    /// then to be ended.
    pub fn handle(
        &mut self,
        connection: &mut Connection,
        event: ClientNodeEvent,
        within: Duration,
    ) -> Result<(), Error> {
        match event {
            ClientNodeEvent::Transport {
                read,
                memory,
                offset,
                size,
                ..
            } => self
                .activation
                .transport(connection, read, (memory, offset, size))?,
            ClientNodeEvent::SetActivation {
                node,
                signal,
                memory,
                offset,
                size,
            } => self
                .activation
                .peer(connection, node, signal, (memory, offset, size))?,
            ClientNodeEvent::Command(command) => self.command(&command)?,
            ClientNodeEvent::PortSetParam {
                direction,
                port,
                id,
                param,
                ..
            } => {
                ours(direction, port)?;
                if id == ParamId::Format.number() {
                    self.format = match param {
                        Value::None => None,
                        chosen => Some(self.chosen(&chosen)?),
                    };
                    self.slots.clear();
                    self.update_port(connection, within)?;
                }
            }
            ClientNodeEvent::PortUseBuffers {
                direction,
                port,
                buffers,
                ..
            } => {
                ours(direction, port)?;
                let slots = buffers
                    .iter()
                    .map(|buffer| Self::slot(connection, buffer))
                    .collect::<Result<Vec<_>, Error>>()?;
                // The link's buffers are the port's: one allocation every
                // link of an output shares, named for the port (of no mix)
                // and for each link alike.
                self.slots = slots;
                self.next_slot = 0;
            }
            ClientNodeEvent::PortSetIo {
                direction,
                port,
                mix,
                id,
                memory,
                offset,
                size,
            } => {
                ours(direction, port)?;
                if id == IO_BUFFERS {
                    if memory == client_node::NO_ID {
                        self.areas.remove(&mix);
                    } else {
                        let area = shared_run(connection, memory, offset, size, Laid::Io)?;
                        self.areas.insert(mix, area);
                    }
                }
            }
            ClientNodeEvent::PortSetMixInfo {
                direction,
                port,
                mix,
                peer,
            } => {
                ours(direction, port)?;
                if peer == client_node::NO_ID {
                    self.areas.remove(&mix);
                }
            }
            ClientNodeEvent::AddPort { .. } | ClientNodeEvent::RemovePort { .. } => {
                return Err(Error::Unknown("a port the node never offered"));
            }
            ClientNodeEvent::SetIo {
                id: IO_POSITION,
                memory,
                offset,
                size,
            } => self
                .activation
                .position(connection, (memory, offset, size))?,
            // The node's own parameters, its other areas and its events: a
            // producer of one port follows its driver, and reads none of
            // them.
            ClientNodeEvent::SetParam { .. }
            | ClientNodeEvent::SetIo { .. }
            | ClientNodeEvent::Event(_) => {}
        }
        Ok(())
    }

    /// A node's command taken: started, paused or suspended -- taken into
    /// the graph's cycles or out of them.
    fn command(&mut self, command: &Value) -> Result<(), Error> {
        match NodeCommand::of(command) {
            Some(NodeCommand::Start) => {
                self.started = true;
                self.activation.start()?;
            }
            Some(NodeCommand::Pause | NodeCommand::Suspend) => {
                self.started = false;
                self.activation.stop()?;
            }
            None => {}
        }
        Ok(())
    }

    /// The format `param` names, where it is one the port offered: of
    /// the offer's size.
    fn chosen(&self, param: &Value) -> Result<VideoFormat, Error> {
        VideoFormat::of(param)
            .ok()
            .filter(|format| format.width == self.offer.width && format.height == self.offer.height)
            .ok_or_else(|| Error::Format(Box::new(param.clone())))
    }

    /// `buffer` mapped: its run, and its block where it lies in a memory of
    /// its own.
    fn slot(connection: &Connection, buffer: &Buffer) -> Result<Slot, Error> {
        let run = shared_run(
            connection,
            buffer.memory,
            buffer.offset,
            buffer.size,
            Laid::Bytes,
        )?;
        let [block] = buffer.blocks.as_slice() else {
            return Err(Error::Unknown("a buffer of other than one block"));
        };
        let mut at = 0_usize;
        let mut header = None;
        for &(kind, size) in &buffer.metas {
            if kind == META_HEADER && size >= HEADER_SIZE {
                header = Some(at);
            }
            let size = usize::try_from(size).map_err(|_| Error::Unknown("a metadata's size"))?;
            at = at
                .checked_add(size.next_multiple_of(8))
                .ok_or(Error::Unknown("a metadata's size"))?;
        }
        let most_size =
            usize::try_from(block.most_size).map_err(|_| Error::Unknown("a block's size"))?;
        let (own, data) = match block.kind {
            DATA_IN_BUFFER => (
                None,
                usize::try_from(block.data).map_err(|_| Error::Unknown("a block's offset"))?,
            ),
            DATA_IN_MEMORY => (
                Some(shared_run(
                    connection,
                    block.data,
                    block.map_offset,
                    block.most_size,
                    Laid::Bytes,
                )?),
                0,
            ),
            _ => return Err(Error::Unknown("a block of another type of memory")),
        };
        let slot = Slot {
            run,
            own,
            data,
            most_size,
            chunk: at,
            header,
            held: Held::Free,
        };
        // The chunk and the block lie within what was mapped, or the
        // buffer is none the daemon laid out.
        let fits = slot
            .chunk
            .checked_add(16)
            .is_some_and(|end| end <= slot.run.len())
            && slot
                .data
                .checked_add(slot.most_size)
                .is_some_and(|end| end <= slot.block().len());
        if !fits {
            return Err(Error::Unknown("a buffer laid out past its memory"));
        }
        Ok(slot)
    }

    /// A frame of the chosen format written into a free buffer of the
    /// port -- the buffers in turn, the one after the last written first --
    /// by `write`, which is given the block's memory, where the frame
    /// begins in it, and the bytes of a row: it is to copy the frame's rows
    /// there. The buffer then holds the newest frame, handed on to every
    /// link at the next cycle; a frame written before that takes its place,
    /// and the older one's buffer is free again. Where the consumers hold
    /// every buffer, no frame is written: they are slower than the frames,
    /// and a frame is dropped for them -- never waited for. Whether it was
    /// written.
    ///
    /// # Errors
    ///
    /// [`Errno`] where `write` failed, or the buffer's chunk or header could
    /// not be written.
    pub fn write_frame(
        &mut self,
        write: impl FnOnce(&SharedMapping, usize, u32) -> Result<(), Errno>,
    ) -> Result<bool, Errno> {
        let Some(format) = self.format else {
            return Ok(false);
        };
        // In turn, as PipeWire's own producer hands out the buffers given
        // back, in the order they were (`stream.c`, its `dequeued` queue): a
        // link's area names the buffer its consumer took once it took it, not
        // once that consumer let it go (the daemon's input mix, `impl-port.c`,
        // `schedule_mix_input`), so the buffer written next is never the one
        // the consumer may still hold -- `pipewiresrc` refuses a buffer it
        // still holds, "not recycled", and the frame is lost.
        let count = self.slots.len();
        let Some(index) = (0..count)
            .map(|step| (self.next_slot + step) % count)
            .find(|&index| self.slots[index].held == Held::Free)
        else {
            return Ok(false);
        };
        let slot = &self.slots[index];
        // A frame larger than the block is not written: the daemon gave
        // smaller buffers than were asked.
        let frame = format.size().zip(format.stride());
        let fits = |&(size, _): &(u32, u32)| {
            usize::try_from(size).is_ok_and(|size| size <= slot.most_size)
        };
        let Some((size, stride)) = frame.filter(fits) else {
            return Ok(false);
        };
        let sequence = self.frames;
        self.frames += 1;
        write(slot.block(), slot.data, stride)?;
        // The chunk (`struct spa_chunk`): the frame from the block's start,
        // its size, its stride, no flags.
        let mut chunk = [0_u8; 16];
        chunk[4..8].copy_from_slice(&size.to_ne_bytes());
        chunk[8..12].copy_from_slice(&stride.to_ne_bytes());
        slot.run.write(slot.chunk, &chunk)?;
        if let Some(header) = slot.header {
            // The header (`struct spa_meta_header`): no flags, no offset,
            // its time, no decoding offset, its sequence.
            let mut bytes = [0_u8; 32];
            bytes[8..16].copy_from_slice(&monotonic().to_ne_bytes());
            bytes[24..32].copy_from_slice(&sequence.to_ne_bytes());
            slot.run.write(header, &bytes)?;
        }
        // A frame not yet handed on is replaced by this one.
        for other in &mut self.slots {
            if other.held == Held::Ready {
                other.held = Held::Free;
            }
        }
        self.slots[index].held = Held::Ready;
        self.next_slot = index + 1;
        Ok(true)
    }

    /// One cycle of the graph run, once the node's eventfd is readable:
    /// each buffer a consumer gave back taken back, the newest frame handed
    /// on, and the nodes to wake counted down.
    ///
    /// # Errors
    ///
    /// [`Error::Memory`] where an area cannot be reached, and
    /// [`Error::Wake`] where a node could not be woken.
    pub fn process(&mut self) -> Result<Cycle, Error> {
        if !self.activation.begin()? {
            return Ok(Cycle::default());
        }
        let mut cycle = Cycle {
            ran: true,
            ..Cycle::default()
        };
        let ready = self
            .slots
            .iter()
            .position(|slot| slot.held == Held::Ready)
            .filter(|_| self.started);
        // An io area's `status` and `buffer_id`: ours SeqCst loads and
        // stores; PipeWire's plain ones (`spa_io_buffers`, `io.h`; read and
        // written by `stream.c` and `impl-port.c`), in the consumer's half
        // of the cycle, handed over by the activations' SeqCst words. The
        // buffer read is foreign: it names a slot only through `get_mut`.
        for area in self.areas.values() {
            let status = area.word(0).map_err(Error::Memory)?;
            let buffer = area.word(4).map_err(Error::Memory)?;
            if status.load(Ordering::SeqCst) == STATUS_HAVE_DATA {
                // The consumer has not taken the last one yet.
                continue;
            }
            // The buffer the area names is given back: taken by the
            // consumer, which the next frames are written past
            // ([`Producer::write_frame`]).
            if let Some(slot) = usize::try_from(buffer.load(Ordering::SeqCst))
                .ok()
                .and_then(|index| self.slots.get_mut(index))
                && let Held::Queued(holders) = slot.held
            {
                slot.held = if holders > 1 {
                    Held::Queued(holders - 1)
                } else {
                    Held::Free
                };
                cycle.returned += 1;
            }
            if let Some(index) = ready {
                buffer.store(u32::try_from(index).unwrap_or(u32::MAX), Ordering::SeqCst);
                status.store(STATUS_HAVE_DATA, Ordering::SeqCst);
                cycle.handed += 1;
            } else {
                buffer.store(client_node::NO_ID, Ordering::SeqCst);
                status.store(STATUS_NEED_DATA, Ordering::SeqCst);
            }
        }
        if let Some(index) = ready {
            self.slots[index].held = if cycle.handed > 0 {
                Held::Queued(cycle.handed)
            } else {
                Held::Ready
            };
        }
        let status = if cycle.handed > 0 {
            STATUS_HAVE_DATA
        } else {
            STATUS_NEED_DATA
        };
        self.activation.finish(status)?;
        Ok(cycle)
    }
}

/// `peer` counted down, and woken where it waits for nothing more
/// (`trigger_target_v1`, and `_v0` for a daemon of the activation's
/// version nought).
fn trigger(peer: &Peer, now: u64) -> Result<(), Error> {
    let activation = &peer.activation;
    // `pending`: ours SeqCst; PipeWire's `SPA_ATOMIC_DEC`, SeqCst
    // (`atomic.h`; `private.h`'s `trigger_target_v1`). `status` the same,
    // by `SPA_ATOMIC_STORE` and `SPA_ATOMIC_CAS` (`trigger_target_v0`,
    // `trigger_target_v1`). `server_version` and `signal_time`: ours
    // SeqCst; PipeWire's plain stores and loads, made before the node is
    // scheduled and in the woken node's own half (`impl-node.c`).
    let pending = activation
        .word(activation::STATE_PENDING)
        .map_err(Error::Memory)?;
    if pending.fetch_sub(1, Ordering::SeqCst) != 1 {
        return Ok(());
    }
    let status = activation.word(activation::STATUS).map_err(Error::Memory)?;
    let version = activation
        .word(activation::SERVER_VERSION)
        .map_err(Error::Memory)?
        .load(Ordering::SeqCst);
    let triggered = if version < activation::VERSION {
        status.store(activation::TRIGGERED, Ordering::SeqCst);
        true
    } else {
        status
            .compare_exchange(
                activation::NOT_TRIGGERED,
                activation::TRIGGERED,
                Ordering::SeqCst,
                Ordering::SeqCst,
            )
            .is_ok()
    };
    if triggered {
        activation
            .long(activation::SIGNAL_TIME)
            .map_err(Error::Memory)?
            .store(now, Ordering::SeqCst);
        (&peer.signal)
            .write_all(&1_u64.to_ne_bytes())
            .map_err(Error::Wake)?;
    }
    Ok(())
}

/// The run of `size` bytes from `offset` of the shared memory `memory`,
/// mapped as the daemon shares it -- writable where the daemon says so --
/// and laid out as `laid`.
///
/// # Errors
///
/// [`Error::Unshared`] for a memory never shared, and [`Error::Memory`]
/// where it cannot be mapped or laid out so: a run too short for its
/// words, or one whose words lie out of line, is refused `EINVAL`, and a
/// run of words the daemon shares read-only, `EPERM`.
pub fn shared_run(
    connection: &Connection,
    memory: u32,
    offset: u32,
    size: u32,
    laid: Laid,
) -> Result<SharedMapping, Error> {
    let shared = connection.memory(memory).ok_or(Error::Unshared)?;
    let size = usize::try_from(size).map_err(|_| Error::Unknown("a run's size"))?;
    let writable = shared.flags & connection::MEMORY_WRITABLE != 0;
    let offset = u64::from(offset);
    let layout: &[Part] = match laid {
        Laid::Activation => &activation::LAYOUT,
        Laid::Io | Laid::Position => &TWO_WORDS,
        Laid::Bytes => {
            return SharedMapping::bytes(&shared.file, offset, size, writable)
                .map_err(Error::Memory);
        }
    };
    SharedMapping::new(&shared.file, offset, size, writable, layout).map_err(Error::Memory)
}

/// Whether `direction` and `port` name the node's one port.
fn ours(direction: Direction, port: u32) -> Result<(), Error> {
    if direction == Direction::Output && port == 0 {
        Ok(())
    } else {
        Err(Error::Unknown("a port the node never offered"))
    }
}

/// Nanoseconds of `CLOCK_MONOTONIC`, as the graph counts its times.
fn monotonic() -> u64 {
    clock_gettime(ClockId::Monotonic).map_or(0, |now| {
        u64::try_from(now.tv_sec)
            .unwrap_or(0)
            .saturating_mul(1_000_000_000)
            .saturating_add(u64::try_from(now.tv_nsec).unwrap_or(0))
    })
}

#[cfg(test)]
mod tests {
    use std::fs::File;
    use std::os::fd::OwnedFd;
    use std::sync::atomic::Ordering;

    use atomos_syscall::event::{EventfdFlags, eventfd};
    use atomos_syscall::fs::{
        FallocateFlags, MemfdFlags, SealFlags, fallocate, fcntl_add_seals, memfd_create,
    };
    use atomos_syscall::mapping::SharedMapping;
    use atomos_syscall_process::Errno;

    use super::{Activation, Error, Peer, activation, long_enough};

    /// A memory file of `length` bytes, all nought, sealed as PipeWire
    /// seals what it shares.
    #[expect(
        clippy::disallowed_methods,
        reason = "sealed as PipeWire's daemon seals what it shares, the producer's tests alone (D-20261231-1857-2)"
    )]
    fn memory(length: usize) -> OwnedFd {
        let file = memfd_create(c"activation", MemfdFlags::ALLOW_SEALING).expect("a memory file");
        fallocate(
            &file,
            FallocateFlags::empty(),
            0,
            u64::try_from(length).expect("small"),
        )
        .expect("its room");
        fcntl_add_seals(&file, SealFlags::GROW | SealFlags::SHRINK | SealFlags::SEAL)
            .expect("sealed");
        file
    }

    /// The whole of `memory`, of `length` bytes, mapped as an activation
    /// is: a mapping of its own each time, so that the test reads what the
    /// node writes.
    fn mapped(memory: &OwnedFd, length: usize) -> SharedMapping {
        SharedMapping::new(memory, 0, length, true, &activation::LAYOUT).expect("mapped")
    }

    /// A run of `length` bytes of a memory file of its own.
    fn run(length: usize) -> SharedMapping {
        mapped(&memory(length), length)
    }

    /// An eventfd that never blocks, as the daemon makes a node's.
    fn wake() -> File {
        File::from(eventfd(0, EventfdFlags::NONBLOCK).expect("an eventfd"))
    }

    /// The word `at` of `run`, now.
    fn word(run: &SharedMapping, at: usize) -> u32 {
        run.word(at).expect("a word").load(Ordering::SeqCst)
    }

    /// Verifies: REQ-PIPEWIRE-15. Technique: state-transition -- a node
    /// before the daemon gave it its transport. Oracle: specification: no
    /// cycle is its to run, and starting, stopping or finishing it touches
    /// nothing.
    #[test]
    fn a_node_with_no_transport_yet_runs_no_cycle_and_its_changes_touch_nothing() {
        let none = Activation::default();
        assert_eq!(none.begin().ok(), Some(false));
        assert!(none.start().is_ok());
        assert!(none.stop().is_ok());
        assert!(none.finish(1).is_ok());
        assert_eq!(none.status(), None);
        assert!(none.wake().is_none());
    }

    /// Verifies: REQ-PIPEWIRE-15. Technique: state-transition. Oracle:
    /// specification (`impl-node.c`, `private.h`): a node not triggered
    /// runs no cycle and finishes none, and one stopped while a cycle
    /// waits for it wakes the nodes after it all the same -- of a daemon
    /// of the activation's version nought, unconditionally
    /// (`trigger_target_v0`).
    #[test]
    fn a_node_not_triggered_runs_no_cycle_and_one_stopped_wakes_the_nodes_after_it() {
        let (own_memory, next_memory) = (memory(activation::LEAST), memory(activation::LEAST));
        let (own, next) = (
            mapped(&own_memory, activation::LEAST),
            mapped(&next_memory, activation::LEAST),
        );
        next.word(activation::STATE_PENDING)
            .expect("a word")
            .store(1, Ordering::SeqCst);
        let later_memory = memory(activation::LEAST);
        let later = mapped(&later_memory, activation::LEAST);
        for (at, value) in [
            (activation::STATE_PENDING, 1),
            (activation::SERVER_VERSION, activation::VERSION),
            (activation::STATUS, activation::TRIGGERED),
        ] {
            later
                .word(at)
                .expect("a word")
                .store(value, Ordering::SeqCst);
        }
        let signal = wake();
        let mut node = Activation {
            own: Some((mapped(&own_memory, activation::LEAST), wake())),
            ..Activation::default()
        };
        node.peers.insert(
            8,
            Peer {
                activation: mapped(&later_memory, activation::LEAST),
                signal: wake(),
            },
        );
        node.peers.insert(
            7,
            Peer {
                activation: mapped(&next_memory, activation::LEAST),
                signal: signal.try_clone().expect("a copy"),
            },
        );
        // Not triggered: no cycle, and a finish finishes nothing.
        assert_eq!(node.begin().ok(), Some(false));
        node.finish(1).expect("finished");
        assert_eq!(word(&own, activation::STATUS), activation::NOT_TRIGGERED);
        assert_eq!(word(&next, activation::STATE_PENDING), 1);
        // Stopped while not yet finished: the next node counted down and
        // woken; one of a daemon of version 1 that is triggered already
        // counted down, not woken again.
        node.stop().expect("stopped");
        assert_eq!(word(&own, activation::STATUS), activation::INACTIVE);
        assert_eq!(word(&next, activation::STATE_PENDING), 0);
        assert_eq!(word(&next, activation::STATUS), activation::TRIGGERED);
        assert_eq!(word(&later, activation::STATE_PENDING), 0);
        assert_eq!(word(&later, activation::STATUS), activation::TRIGGERED);
        // Stopped again: no cycle waits for it, and nothing is counted.
        node.stop().expect("stopped");
        assert_eq!(word(&later, activation::STATE_PENDING), 0);
        let mut count = [0_u8; 8];
        assert_eq!(atomos_syscall::io::read(&signal, &mut count).ok(), Some(8));
        assert_eq!(u64::from_ne_bytes(count), 1);
    }

    /// Verifies: REQ-PIPEWIRE-15. Technique: fault-injection -- an eventfd
    /// that cannot be read. Oracle: specification: the cycle fails, never
    /// runs on a count it could not read.
    #[test]
    fn a_wake_that_cannot_be_read_fails_the_cycle() {
        let unreadable = File::options()
            .write(true)
            .open("/dev/null")
            .expect("a file every Linux has");
        let node = Activation {
            own: Some((run(activation::LEAST), unreadable)),
            ..Activation::default()
        };
        assert!(matches!(node.begin(), Err(Error::Memory(Errno::BADF))));
    }

    /// Verifies: REQ-PIPEWIRE-15. Technique: boundary. Oracle:
    /// specification: a run one byte short of what the node reads of an
    /// activation is none, one of it is one.
    #[test]
    fn a_run_shorter_than_an_activation_is_none() {
        let least = u32::try_from(activation::LEAST).expect("small");
        assert!(matches!(long_enough(least - 1), Err(Error::Unknown(_))));
        assert!(long_enough(least).is_ok());
    }
}
