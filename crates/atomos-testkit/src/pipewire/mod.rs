// SPDX-License-Identifier: Apache-2.0

//! A consumer of a video stream of PipeWire's graph, the tests' own: a
//! client node of one input port that takes raw video of one size, whose
//! buffers the daemon makes and links to a producer -- as a viewer's stream
//! in the graph is -- through atomos's one client of PipeWire's native
//! protocol (`atomos_pipewire`, decision 0332). It reads each frame handed
//! to it, and gives each buffer back at once, or -- holding -- keeps every
//! one, as a consumer slower than the frames does. What it is handed is the
//! daemon's doing: the format negotiated between both ports, the buffers
//! made for the link, and the cycle the driver runs; the producer is held
//! to what arrives here, from another client of the daemon.
//!
//! Where the daemon refuses it or what it hands cannot be read, it says so
//! as an [`Error`]: a test that meets one has failed.
//!
//! The daemon it is a client of is the tests' one PipeWire daemon
//! ([`daemon`]), started on a runtime directory of the test's own.

pub mod daemon;

use std::os::fd::{AsFd, BorrowedFd};
use std::sync::atomic::Ordering;
use std::time::Duration;

use atomos_pipewire::client_node::{
    Buffer, ClientNodeEvent, ClientNodeMethod, DATA_IN_BUFFER, NO_ID, NodeUpdate, PortUpdate,
};
use atomos_pipewire::connection::Connection;
use atomos_pipewire::pod::{
    Choice, ChoiceKind, Elements, Object, Property, Rectangle, Text, Value,
};
use atomos_pipewire::properties::Properties;
use atomos_pipewire::protocol::{Direction, Event, Refusal};
use atomos_pipewire::stream::{self, Activation, STATUS_HAVE_DATA, STATUS_NEED_DATA};
use atomos_syscall::mapping::SharedMapping;
use atomos_syscall_process::Errno;

use crate::timeout::Timeout;

/// What stops the viewer.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A word it names itself by holds a zero.
    #[error("a word of the viewer's holds a zero")]
    Text(#[source] atomos_pipewire::pod::Error),
    /// Its connection failed.
    #[error("the viewer's connection failed")]
    Connection(#[source] atomos_pipewire::connection::Error),
    /// Its node's memory, activation or cycle failed.
    #[error("the viewer's node failed")]
    Node(#[source] stream::Error),
    /// The daemon refused it.
    #[error("the daemon refused the viewer: {0}")]
    Refused(Refusal),
    /// A buffer of its link is not one block of data in the buffer's own
    /// memory.
    #[error("a buffer of the viewer's link is not one block in its own memory")]
    Buffer,
    /// A buffer or its port's area could not be read.
    #[error("a buffer or the port's area of the viewer could not be read")]
    Read(#[source] Errno),
}

/// One buffer the daemon made for the viewer's link, mapped.
#[derive(Debug)]
struct Held {
    /// Its run.
    run: SharedMapping,
    /// Where its chunk lies in the run.
    chunk: usize,
    /// Where its block lies in the run.
    data: usize,
}

/// The viewer.
#[derive(Debug)]
pub struct Viewer {
    /// Its connection.
    connection: Connection,
    /// Its place in the cycle.
    activation: Activation,
    /// Its port's area.
    io: Option<SharedMapping>,
    /// Its port's buffers.
    buffers: Vec<Held>,
    /// Whether the graph started it.
    started: bool,
    /// Every frame handed to it, its bytes.
    received: Vec<Vec<u8>>,
    /// The buffer each frame came in, its id.
    taken: Vec<u32>,
    /// Whether it keeps each buffer rather than give it back.
    holding: bool,
}

/// `key` of `value`, of no flags.
fn property(key: u32, value: Value) -> Property {
    Property {
        key,
        flags: 0,
        value,
    }
}

/// The node's own of `event`, none where it is the connection's; the
/// daemon's refusal as the error it is.
fn of_the_node(event: Event) -> Result<Option<ClientNodeEvent>, Error> {
    match event {
        Event::ClientNode(event) => Ok(Some(event)),
        Event::Error(refusal) => Err(Error::Refused(refusal)),
        _ => Ok(None),
    }
}

/// `buffer`, one the daemon made for the link, mapped through
/// `connection`.
fn held(connection: &Connection, buffer: &Buffer) -> Result<Held, Error> {
    let block = <&[_; 1]>::try_from(buffer.blocks.as_slice())
        .ok()
        .map(|[block]| block)
        .filter(|block| block.kind == DATA_IN_BUFFER)
        .ok_or(Error::Buffer)?;
    // Its metadata first, each padded to eight bytes; then its chunk.
    let metas: u32 = buffer
        .metas
        .iter()
        .map(|&(_, size)| size.next_multiple_of(8))
        .sum();
    let run = stream::shared_run(connection, buffer.memory, buffer.offset, buffer.size);
    Ok(Held {
        run: run.map_err(Error::Node)?,
        chunk: usize::try_from(metas).map_err(|_| Error::Buffer)?,
        data: usize::try_from(block.data).map_err(|_| Error::Buffer)?,
    })
}

impl Viewer {
    /// A viewer of raw video of `width` by `height` on `connection`, named
    /// `name`.
    ///
    /// # Errors
    ///
    /// Where `name` holds a zero, or the daemon does not take the node or
    /// its port.
    pub fn new(
        mut connection: Connection,
        name: &str,
        width: u32,
        height: u32,
    ) -> Result<Self, Error> {
        let named = Text::new(name).map_err(Error::Text)?;
        let words = [
            "node.name",
            "media.class",
            "Stream/Input/Video",
            "node.want-driver",
            "true",
        ]
        .map(Text::new);
        let [key, class, video, driver, yes] = words.map(|word| word.map_err(Error::Text));
        let properties = Properties::new()
            .with(key?, named)
            .with(class?, video?)
            .with(driver?, yes?);
        let within = Timeout::Answer.duration();
        let created = connection.create_client_node(&properties, within);
        let node = created.map_err(Error::Connection)?;
        let update = ClientNodeMethod::Update {
            params: Vec::new(),
            info: NodeUpdate {
                most_input_ports: 1,
                most_output_ports: 0,
                flags: 1,
                properties,
                params: Vec::new(),
            },
        };
        let size = Value::Rectangle(Rectangle { width, height });
        let formats = Value::Object(Object {
            kind: 0x4_0003,
            id: 3,
            properties: vec![
                property(1, Value::Id(2)),
                property(2, Value::Id(1)),
                property(
                    0x2_0001,
                    Value::Choice(Choice {
                        kind: ChoiceKind::Enum,
                        flags: 0,
                        values: Elements::Id(vec![7, 7, 11]),
                    }),
                ),
                property(0x2_0003, size),
            ],
        });
        let port = ClientNodeMethod::PortUpdate {
            direction: Direction::Input,
            port: 0,
            params: vec![formats],
            info: PortUpdate {
                flags: 0,
                properties: Properties::new(),
                params: vec![(3, 2), (4, 6)],
            },
        };
        for method in [update, port, ClientNodeMethod::SetActive(true)] {
            let sent = connection.send_client_node(&node, &method, within);
            sent.map_err(Error::Connection)?;
        }
        Ok(Self {
            connection,
            activation: Activation::default(),
            io: None,
            buffers: Vec::new(),
            started: false,
            received: Vec::new(),
            taken: Vec::new(),
            holding: false,
        })
    }

    /// The eventfd the graph wakes it by.
    #[must_use]
    pub fn wake(&self) -> Option<BorrowedFd<'_>> {
        self.activation.wake()
    }

    /// The connection's descriptor.
    #[must_use]
    pub fn socket(&self) -> BorrowedFd<'_> {
        self.connection.as_fd()
    }

    /// Whether its port has buffers and an area.
    #[must_use]
    pub fn ready(&self) -> bool {
        self.io.is_some() && !self.buffers.is_empty() && self.started
    }

    /// Every event that came taken in.
    ///
    /// # Errors
    ///
    /// Where the connection fails, the daemon refuses the viewer, or what
    /// it hands cannot be mapped.
    pub fn receive(&mut self) -> Result<(), Error> {
        while let Some(event) = self
            .connection
            .receive(Duration::ZERO)
            .map_err(Error::Connection)?
        {
            if let Some(event) = of_the_node(event)? {
                self.handle(event)?;
            }
        }
        Ok(())
    }

    /// One event of its node taken in.
    fn handle(&mut self, event: ClientNodeEvent) -> Result<(), Error> {
        match event {
            ClientNodeEvent::Transport {
                read,
                memory,
                offset,
                size,
                ..
            } => {
                let taken =
                    self.activation
                        .transport(&mut self.connection, read, (memory, offset, size));
                taken.map_err(Error::Node)?;
            }
            ClientNodeEvent::SetActivation {
                node,
                signal,
                memory,
                offset,
                size,
            } => {
                let taken = self.activation.peer(
                    &mut self.connection,
                    node,
                    signal,
                    (memory, offset, size),
                );
                taken.map_err(Error::Node)?;
            }
            ClientNodeEvent::SetIo {
                id: stream::IO_POSITION,
                memory,
                offset,
                size,
            } => {
                let taken = self
                    .activation
                    .position(&self.connection, (memory, offset, size));
                taken.map_err(Error::Node)?;
            }
            ClientNodeEvent::PortSetIo {
                id: 1,
                memory,
                offset,
                size,
                ..
            } => {
                let area = (memory != NO_ID)
                    .then(|| stream::shared_run(&self.connection, memory, offset, size));
                self.io = area.transpose().map_err(Error::Node)?;
            }
            ClientNodeEvent::PortUseBuffers { buffers, .. } => {
                let held = buffers.iter().map(|buffer| held(&self.connection, buffer));
                self.buffers = held.collect::<Result<_, _>>()?;
            }
            // Started by the graph; a pause is not followed, as no test
            // pauses it.
            ClientNodeEvent::Command(Value::Object(Object {
                kind: 0x3_0002,
                id: 2,
                ..
            })) => {
                self.started = true;
                self.activation.start().map_err(Error::Node)?;
            }
            _ => {}
        }
        Ok(())
    }

    /// One cycle run, its eventfd readable: the frame handed to it read,
    /// and its buffer given back unless it holds them.
    ///
    /// # Errors
    ///
    /// Where the cycle, the port's area or the buffer cannot be read.
    pub fn process(&mut self) -> Result<(), Error> {
        // A wake that is not of a cycle of its runs none.
        let began = self.activation.begin().map_err(Error::Node)?;
        let taken = self.io.as_ref().filter(|_| began).map(|io| self.take(io));
        let handed = taken.transpose()?;
        for (id, frame) in handed.into_iter().flatten() {
            self.received.push(frame);
            self.taken.push(id);
        }
        let finished = began.then(|| self.activation.finish(STATUS_NEED_DATA));
        finished.transpose().map_err(Error::Node)?;
        Ok(())
    }

    /// The frame its port's area `io` says was handed, read with its
    /// buffer's id, and the buffer given back unless it holds them; none
    /// where none was.
    fn take(&self, io: &SharedMapping) -> Result<Option<(u32, Vec<u8>)>, Error> {
        // `status` and `buffer_id`: ours SeqCst loads and stores; the
        // producer's plain ones (`spa_io_buffers`, PipeWire 1.4.2's
        // `spa/include/spa/node/io.h`, written by its `stream.c`), or
        // SeqCst where the producer is atomos-pipewire's, in the
        // producer's half of the cycle, handed over by the activations'
        // SeqCst words (`spa/include/spa/utils/atomic.h`). The id read is
        // foreign: it names a buffer only through `get`.
        let status = io.word(0).map_err(Error::Read)?;
        let buffer = io.word(4).map_err(Error::Read)?;
        if status.load(Ordering::SeqCst) != STATUS_HAVE_DATA {
            return Ok(None);
        }
        let id = buffer.load(Ordering::SeqCst);
        let held = usize::try_from(id)
            .ok()
            .and_then(|index| self.buffers.get(index))
            .ok_or(Error::Buffer)?;
        let mut chunk = [0_u8; 16];
        held.run.read(held.chunk, &mut chunk).map_err(Error::Read)?;
        let [_, _, _, _, a, b, c, d, ..] = chunk;
        let size = usize::try_from(u32::from_ne_bytes([a, b, c, d])).map_err(|_| Error::Buffer)?;
        let mut frame = vec![0; size];
        held.run.read(held.data, &mut frame).map_err(Error::Read)?;
        buffer.store(if self.holding { NO_ID } else { id }, Ordering::SeqCst);
        status.store(STATUS_NEED_DATA, Ordering::SeqCst);
        Ok(Some((id, frame)))
    }

    /// Every frame handed to it so far, its bytes.
    #[must_use]
    pub fn received(&self) -> &[Vec<u8>] {
        &self.received
    }

    /// The buffer each frame came in, its id.
    #[must_use]
    pub fn taken(&self) -> &[u32] {
        &self.taken
    }

    /// Keeps every buffer from now rather than give it back, as a consumer
    /// slower than the frames does.
    pub const fn hold(&mut self) {
        self.holding = true;
    }
}

#[cfg(test)]
mod tests {
    use atomos_pipewire::protocol::{Event, Refusal};

    use super::{Error, of_the_node};

    /// Verifies: REQ-PIPEWIRE-15. Technique: partition -- an event of the
    /// connection's, and a refusal of the daemon's. Oracle: specification
    /// (a refusal stops the viewer, and says why).
    #[test]
    fn a_refusal_stops_the_viewer_and_an_event_of_the_connection_s_is_none_of_the_node_s() {
        assert!(matches!(of_the_node(Event::RemoveId(3)), Ok(None)));
        let refusal = Refusal {
            id: 2,
            sequence: 1,
            result: -1,
            message: None,
        };
        let refused = of_the_node(Event::Error(refusal.clone()));
        assert!(
            matches!(&refused, Err(Error::Refused(kept)) if *kept == refusal),
            "{refused:?}"
        );
        assert_eq!(
            refused.map_err(|error| atomos_error::said(&error)).err(),
            Some("the daemon refused the viewer: error -1".to_owned())
        );
    }
}
