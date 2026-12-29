// SPDX-License-Identifier: Apache-2.0
//
// From quinn-proto 0.11.19 (src/connection/streams/mod.rs), under the MIT
// licence or the Apache License 2.0; its notice is in this crate's
// ATTRIBUTION.md. Adopted and changed for atomos as decision 0382 records.

//! A connection's streams as the application sees them (RFC 9000 sections
//! 2 and 3): opening and accepting them, writing to and reading from them,
//! stopping and resetting them, and the events that tell of them.

mod recv;
mod send;
mod state;

use std::collections::{BinaryHeap, hash_map};
use std::fmt;

use thiserror::Error;

use super::spaces::{Retransmits, ThinRetransmits};
use crate::{Dir, StreamId, VarInt, frame};
use recv::Recv;
use send::{Send, SendState};
use state::{get_or_insert_recv, get_or_insert_send};

pub use recv::{Chunks, Unread, Unreadable};
pub use send::{Unfinished, Unwritten};
pub(crate) use state::StreamsState;

/// The opening and accepting of a connection's streams.
pub struct Streams<'a> {
    pub(super) state: &'a mut StreamsState,
    pub(super) conn_state: &'a super::State,
}

impl fmt::Debug for Streams<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("Streams").finish_non_exhaustive()
    }
}

impl Streams<'_> {
    /// Opens a stream in direction `dir`, where the peer's limit allows one
    /// more; `None` where it does not or the connection is closed.
    pub fn open(&mut self, dir: Dir) -> Option<StreamId> {
        if self.conn_state.is_closed() {
            return None;
        }

        // Where the limit stops it, a STREAMS_BLOCKED frame (RFC 9000
        // section 19.14) would tell the peer; none is sent.
        if self.state.next[dir as usize] >= self.state.max[dir as usize] {
            return None;
        }

        self.state.next[dir as usize] += 1;
        let id = StreamId::new(self.state.side, dir, self.state.next[dir as usize] - 1);
        self.state.insert(false, id);
        self.state.send_streams += 1;
        Some(id)
    }

    /// Accepts the next stream the peer opened in direction `dir`; `None`
    /// where there is none new.
    ///
    /// It changes neither the flow control of data nor the limit of streams
    /// open at once.
    pub fn accept(&mut self, dir: Dir) -> Option<StreamId> {
        if self.state.next_remote[dir as usize] == self.state.next_reported_remote[dir as usize] {
            return None;
        }

        let index = self.state.next_reported_remote[dir as usize];
        self.state.next_reported_remote[dir as usize] = index + 1;
        if dir == Dir::Bi {
            self.state.send_streams += 1;
        }

        Some(StreamId::new(!self.state.side, dir, index))
    }

    /// The number of streams that may have unacknowledged data.
    #[must_use]
    pub fn send_streams(&self) -> usize {
        self.state.send_streams
    }
}

/// The receiving half of one stream, as the application uses it.
pub struct RecvStream<'a> {
    pub(super) id: StreamId,
    pub(super) state: &'a mut StreamsState,
    pub(super) pending: &'a mut Retransmits,
}

impl fmt::Debug for RecvStream<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RecvStream")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

impl RecvStream<'_> {
    /// Starts reading the stream.
    ///
    /// Each read hands out at most the `max_length` it is given, `usize::MAX`
    /// reading fastest. With `ordered`, each run's offset follows the last
    /// run's end; without it, runs come as the data arrives, each with its
    /// offset in [`Chunk`](crate::Chunk), which may help where losses would
    /// otherwise fill the window before they are sent again. A stream may
    /// turn from ordered reads to unordered ones, not back:
    /// [`Unreadable::IllegalOrderedRead`]. Either way the stream's
    /// flow-control window is granted from its prefix read whole.
    ///
    /// # Errors
    ///
    /// [`Unreadable::ClosedStream`] where the stream is not open for
    /// reading or was stopped, [`Unreadable::IllegalOrderedRead`] where an
    /// ordered read follows unordered ones.
    pub fn read(&mut self, ordered: bool) -> Result<Chunks<'_>, Unreadable> {
        Chunks::new(self.id, ordered, self.state, self.pending)
    }

    /// Stops taking the stream's data: drops what is unread and asks the
    /// peer, with `error_code`, to stop sending. Every later use of the
    /// stream fails with [`ClosedStream`].
    ///
    /// # Errors
    ///
    /// [`ClosedStream`] where the stream is not open for reading or was
    /// stopped already.
    pub fn stop(&mut self, error_code: VarInt) -> Result<(), ClosedStream> {
        let hash_map::Entry::Occupied(mut entry) = self.state.recv.entry(self.id) else {
            return Err(ClosedStream { _private: () });
        };
        let stream = get_or_insert_recv(self.state.stream_receive_window)(entry.get_mut());

        let (read_credits, stop_sending) = stream.stop()?;
        if stop_sending.should_transmit() {
            self.pending.stop_sending.push(frame::StopSending {
                id: self.id,
                error_code,
            });
        }

        // A stopped stream is kept until it is finished or reset, so that the
        // connection's flow control counts the data dropped; where its final
        // size is known, it goes at once.
        let known = !stream.final_offset_unknown();
        if known && let Some(recv) = entry.remove() {
            self.state.stream_recv_freed(self.id, recv);
        }

        if self.state.add_read_credits(read_credits).should_transmit() {
            self.pending.max_data = true;
        }

        Ok(())
    }
}

/// The send half of one stream, as the application uses it.
pub struct SendStream<'a> {
    pub(super) id: StreamId,
    pub(super) state: &'a mut StreamsState,
    pub(super) pending: &'a mut Retransmits,
    pub(super) conn_state: &'a super::State,
}

impl fmt::Debug for SendStream<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SendStream")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

impl SendStream<'_> {
    /// Writes `data` to the stream, and returns the number of bytes taken.
    ///
    /// # Errors
    ///
    /// [`Unwritten::Blocked`] where flow control or the send window takes
    /// nothing now, [`Unwritten::Stopped`] where the peer stopped the
    /// stream, [`Unwritten::ClosedStream`] where it is not open for writing.
    pub fn write(&mut self, data: &[u8]) -> Result<usize, Unwritten> {
        if self.conn_state.is_closed() {
            return Err(Unwritten::Blocked);
        }

        let limit = self.state.write_limit();

        let max_send_data = self.state.max_send_data(self.id);

        let stream = self
            .state
            .send
            .get_mut(&self.id)
            .map(get_or_insert_send(max_send_data))
            .ok_or(Unwritten::ClosedStream)?;

        if limit == 0 {
            if !stream.connection_blocked {
                stream.connection_blocked = true;
                self.state.connection_blocked.push(self.id);
            }
            // Blocking is reported for the peer's limit, not for the send
            // window of this endpoint's own.
            if self.state.data_sent == self.state.max_data
                && self.state.data_blocked_limit != Some(self.state.max_data)
            {
                self.state.data_blocked_limit = Some(self.state.max_data);
                self.pending.data_blocked = true;
            }
            return Err(Unwritten::Blocked);
        }

        let was_pending = stream.is_pending();
        let written = match stream.write(data, limit) {
            Ok(written) => written,
            Err(Unwritten::Blocked) => {
                if stream.data_blocked_limit != Some(stream.max_data) {
                    stream.data_blocked_limit = Some(stream.max_data);
                    self.pending.stream_data_blocked.insert(self.id);
                }
                return Err(Unwritten::Blocked);
            }
            Err(error) => return Err(error),
        };
        self.state.data_sent += written as u64;
        self.state.buffered_data += written as u64;
        if !was_pending {
            self.state.pending.push_pending(self.id, stream.priority);
        }
        Ok(written)
    }

    /// Finishes the stream: no more data will be written to it.
    ///
    /// Where this fails, no [`StreamEvent::Finished`] follows.
    ///
    /// # Errors
    ///
    /// [`Unfinished::Stopped`] where the peer stopped the stream,
    /// [`Unfinished::ClosedStream`] where it is not open for writing or was
    /// finished or reset already.
    pub fn finish(&mut self) -> Result<(), Unfinished> {
        let max_send_data = self.state.max_send_data(self.id);
        let stream = self
            .state
            .send
            .get_mut(&self.id)
            .map(get_or_insert_send(max_send_data))
            .ok_or(Unfinished::ClosedStream)?;

        let was_pending = stream.is_pending();
        stream.finish()?;
        if !was_pending {
            self.state.pending.push_pending(self.id, stream.priority);
        }

        Ok(())
    }

    /// Abandons the stream, telling the peer `error_code`.
    ///
    /// # Errors
    ///
    /// [`ClosedStream`] where the stream is not open for writing or was reset
    /// already.
    pub fn reset(&mut self, error_code: VarInt) -> Result<(), ClosedStream> {
        let max_send_data = self.state.max_send_data(self.id);
        let stream = self
            .state
            .send
            .get_mut(&self.id)
            .map(get_or_insert_send(max_send_data))
            .ok_or(ClosedStream { _private: () })?;

        if matches!(stream.state, SendState::ResetSent) {
            return Err(ClosedStream { _private: () });
        }

        // The send window gets back what the data not to be sent held; flow
        // control stays, as the peer grants credit by the final size the
        // RESET_STREAM frame carries.
        self.state.buffered_data -= stream.pending.buffered();
        stream.reset();
        self.pending.reset_stream.push((self.id, error_code));

        // A stream closed but not yet forgotten is not opened again.
        Ok(())
    }

    /// Sets the stream's priority: a stream of a higher one sends first.
    ///
    /// # Errors
    ///
    /// [`ClosedStream`] where the stream is not open for writing.
    pub fn set_priority(&mut self, priority: i32) -> Result<(), ClosedStream> {
        let max_send_data = self.state.max_send_data(self.id);
        let stream = self
            .state
            .send
            .get_mut(&self.id)
            .map(get_or_insert_send(max_send_data))
            .ok_or(ClosedStream { _private: () })?;

        stream.priority = priority;
        Ok(())
    }
}

/// The streams with data to send, by priority.
#[derive(Debug)]
struct PendingStreamsQueue {
    /// The streams, the highest priority first.
    streams: BinaryHeap<PendingStream>,
    /// The stream to write next, where `TransportConfig::send_fairness` is
    /// off and a stream's write stopped with data left
    /// (`reinsert_pending`).
    next: Option<PendingStream>,
    /// A counter that only falls, by which streams of one priority take turns.
    /// It starts at `u64::MAX` and falls by one a push, which never reaches
    /// zero in practice.
    recency: u64,
}

impl PendingStreamsQueue {
    /// No stream with data to send.
    fn new() -> Self {
        Self {
            streams: BinaryHeap::new(),
            next: None,
            recency: u64::MAX,
        }
    }

    /// Puts back a stream with data left, to be written next.
    fn reinsert_pending(&mut self, id: StreamId, priority: i32) {
        debug_assert!(
            self.next.is_none(),
            "the stream put back was popped before, which emptied the slot"
        );

        self.next = Some(PendingStream {
            priority,
            // Its value does not matter here.
            recency: self.recency,
            id,
        });
    }

    /// Queues stream `id` with `priority`, after the streams of that priority
    /// queued already.
    fn push_pending(&mut self, id: StreamId, priority: i32) {
        // Without fairness a stream put back is not passed even by a higher
        // priority: a stream begun is finished first, which keeps its data
        // together.

        // The counter only falls, so a stream queued now goes after every one
        // queued before at its priority: streams that still have data after
        // a write go round in turn.
        self.recency -= 1;
        self.streams.push(PendingStream {
            priority,
            recency: self.recency,
            id,
        });
    }

    /// The stream to write next.
    fn pop(&mut self) -> Option<PendingStream> {
        self.next.take().or_else(|| self.streams.pop())
    }

    /// The streams queued, in no order.
    fn iter(&self) -> impl Iterator<Item = &PendingStream> {
        self.next.iter().chain(self.streams.iter())
    }

    /// The number of streams queued.
    #[cfg(test)]
    fn len(&self) -> usize {
        self.streams.len() + usize::from(self.next.is_some())
    }
}

/// A stream with data to send, ordered by its priority and then its recency.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct PendingStream {
    /// The stream's priority.
    // Above `recency`, so that the derived order compares it first.
    priority: i32,
    /// Among streams of one priority, which goes first: the larger. It starts
    /// at `u64::MAX`, and a stream that writes data gets one less than the
    /// lowest so far, so that every other stream of its priority goes once
    /// before it again.
    recency: u64,
    /// The stream.
    // Each queued stream's `recency` differs, so the ID, last, never decides
    // the order.
    id: StreamId,
}

/// What the application is to learn of its streams.
#[derive(Debug, PartialEq, Eq)]
pub enum StreamEvent {
    /// The peer opened one or more streams, which may be readable.
    Opened {
        /// The streams' direction.
        dir: Dir,
    },
    /// An open stream likely has data or an error to read.
    Readable {
        /// The stream.
        id: StreamId,
    },
    /// A stream whose write was blocked may take one now, or was stopped.
    ///
    /// Only for streams that are open.
    Writable {
        /// The stream.
        id: StreamId,
    },
    /// A finished stream was acknowledged whole, or stopped.
    Finished {
        /// The stream.
        id: StreamId,
    },
    /// The peer asked this endpoint to stop sending on a stream.
    Stopped {
        /// The stream.
        id: StreamId,
        /// The peer's code.
        error_code: VarInt,
    },
    /// At least one more stream may be opened in a direction.
    Available {
        /// The direction.
        dir: Dir,
    },
}

/// Whether a frame is to be sent.
///
/// A `bool` that `#[must_use]` keeps from being dropped unread.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[must_use = "A frame might need to be enqueued"]
pub struct ShouldTransmit(bool);

impl ShouldTransmit {
    /// Whether a frame is to be sent.
    #[must_use]
    pub fn should_transmit(self) -> bool {
        self.0
    }
}

/// A stream that has not been opened, or was finished or reset already.
#[derive(Debug, Clone, PartialEq, Eq, Default, Error)]
#[error("the stream is not open: never opened, or finished or reset already")]
pub struct ClosedStream {
    _private: (),
}

/// One of a stream's two halves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StreamHalf {
    /// The half that sends.
    Send,
    /// The half that receives.
    Recv,
}
