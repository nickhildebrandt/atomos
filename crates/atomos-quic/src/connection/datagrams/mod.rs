// SPDX-License-Identifier: Apache-2.0
//
// From quinn-proto 0.11.19 (src/connection/datagrams.rs), under the MIT
// licence or the Apache License 2.0; its notice is in this crate's
// ATTRIBUTION.md. Adopted and changed for atomos as decision 0382 records.

//! Unreliable datagrams (RFC 9221): the application's interface to send and
//! receive them, and the connection's buffers of those queued to send and
//! received, each bounded in memory.

use std::collections::VecDeque;

use bytes::Bytes;
use thiserror::Error;

use super::{Connection, Event};
use crate::{
    TransportError,
    frame::{Datagram, FrameStruct},
};

/// The interface to a connection's unreliable datagrams.
#[derive(Debug)]
pub struct Datagrams<'a> {
    pub(super) conn: &'a mut Connection,
}

impl Datagrams<'_> {
    /// Queues an unreliable, unordered datagram to be sent at once.
    ///
    /// Where `drop` is true, datagrams queued earlier and not sent yet may
    /// be dropped, oldest first, to make room for this one. Where it is
    /// false and there is no room, [`Unsent::Blocked`] returns
    /// the datagram, and [`Event::DatagramsUnblocked`] follows once
    /// datagrams have been sent.
    ///
    /// # Errors
    ///
    /// [`Unsent::Disabled`] where datagrams are switched off
    /// here, [`Unsent::UnsupportedByPeer`] where the peer takes
    /// none, [`Unsent::TooLarge`] for a datagram above
    /// [`max_size`](Self::max_size) or the send buffer, and
    /// [`Unsent::Blocked`] where `drop` is false and the buffer
    /// has no room.
    pub fn send(&mut self, data: Bytes, drop: bool) -> Result<(), Unsent> {
        if self.conn.config.datagram_receive_buffer_size.is_none() {
            return Err(Unsent::Disabled);
        }
        let max = self.max_size().ok_or(Unsent::UnsupportedByPeer)?;
        let send_buffer_size = self.conn.config.datagram_send_buffer_size;
        let Some(max_buffer_payload) = send_buffer_size.checked_sub(size_of::<Datagram>()) else {
            return Err(Unsent::TooLarge);
        };
        if data.len() > Ord::min(max, max_buffer_payload) {
            return Err(Unsent::TooLarge);
        }
        if drop {
            self.conn
                .datagrams
                .make_space_for(data.len(), send_buffer_size);
        } else if !self
            .conn
            .datagrams
            .has_send_buffer_space(data.len(), send_buffer_size)
        {
            self.conn.datagrams.send_blocked = true;
            return Err(Unsent::Blocked(data));
        }
        self.conn.datagrams.outgoing.push_back(Datagram { data });
        Ok(())
    }

    /// Drops the queued datagrams that no longer fit the active path, and
    /// wakes a sender that was blocked.
    pub(super) fn drop_oversized(&mut self) {
        let Some(max_datagram_size) = self.max_size() else {
            return;
        };
        if !self.conn.datagrams.drop_oversized(max_datagram_size)
            || !self.conn.datagrams.send_blocked
        {
            return;
        }

        self.conn.datagrams.send_blocked = false;
        self.conn.events.push_back(Event::DatagramsUnblocked);
    }

    /// The largest datagram [`send`](Self::send) takes now, or `None` where
    /// the peer takes none or they are switched off here.
    ///
    /// It follows the path's MTU as it changes over the connection's life.
    /// The peer may set any small limit of its own; where its limit is
    /// large, this is a little over a kilobyte at least. It need not be the
    /// largest datagram this end receives.
    #[must_use]
    pub fn max_size(&self) -> Option<usize> {
        // The overhead is reckoned for the longest packet number, which
        // costs at most 3 bytes, so that a sender of the largest datagrams
        // loses none to the packet number's length changing.
        let max_size = usize::from(self.conn.path.current_mtu())
            .saturating_sub(self.conn.predict_1rtt_overhead(None))
            .saturating_sub(Datagram::SIZE_BOUND);
        let limit = self
            .conn
            .peer_params
            .max_datagram_frame_size?
            .into_inner()
            .saturating_sub(Datagram::SIZE_BOUND as u64);
        Some(usize::try_from(limit).map_or(max_size, |limit| limit.min(max_size)))
    }

    /// The next datagram received, if any.
    pub fn recv(&mut self) -> Option<Bytes> {
        self.conn.datagrams.recv()
    }

    /// The room left in the buffer of datagrams to send.
    ///
    /// While it is above 0, [`send`](Self::send)ing a datagram of at most
    /// this size drops no older one.
    #[must_use]
    pub fn send_buffer_space(&self) -> usize {
        self.conn
            .config
            .datagram_send_buffer_size
            .saturating_sub(self.conn.datagrams.outgoing.memory_used())
            .saturating_sub(size_of::<Datagram>())
    }
}

/// A connection's datagrams: those received and not read yet, those queued
/// to send, and whether a sender waits for room.
#[derive(Default)]
pub(super) struct DatagramState {
    pub(super) incoming: DatagramBuffer,
    pub(super) outgoing: DatagramBuffer,
    pub(super) send_blocked: bool,
}

impl DatagramState {
    /// Takes in a DATAGRAM frame the peer sent, dropping the oldest unread
    /// datagrams where the receive buffer of `window` bytes has no room;
    /// whether the buffer was empty before.
    ///
    /// # Errors
    ///
    /// A `PROTOCOL_VIOLATION` where this end announced no datagram support
    /// (RFC 9221 section 3) or the datagram alone is beyond the buffer.
    #[expect(
        clippy::ref_option,
        reason = "the connection hands its configuration's field as it holds it; taking \
                  Option<usize> would change the caller in connection/mod.rs"
    )]
    pub(super) fn received(
        &mut self,
        datagram: Datagram,
        window: &Option<usize>,
    ) -> Result<bool, TransportError> {
        let Some(window) = *window else {
            return Err(TransportError::PROTOCOL_VIOLATION(
                "unexpected DATAGRAM frame",
            ));
        };

        let size_with_overhead = datagram.data.len().saturating_add(size_of::<Datagram>());

        if size_with_overhead > window {
            return Err(TransportError::PROTOCOL_VIOLATION("oversized datagram"));
        }

        let was_empty = self.incoming.is_empty();
        // The datagram fits an empty buffer, so this ends at the latest once
        // every unread one is dropped.
        while self
            .incoming
            .memory_used()
            .saturating_add(size_with_overhead)
            > window
        {
            self.incoming.pop_front();
        }

        self.incoming.push_back(datagram);
        Ok(was_empty)
    }

    /// Drops the oldest queued datagrams until one of `datagram_len` bytes
    /// fits a send buffer of `send_buffer_size`.
    fn make_space_for(&mut self, datagram_len: usize, send_buffer_size: usize) {
        while !self.has_send_buffer_space(datagram_len, send_buffer_size) {
            if self.outgoing.pop_front().is_none() {
                break;
            }
        }
    }

    /// Whether a datagram of `datagram_len` bytes fits a send buffer of
    /// `send_buffer_size` beside those queued.
    fn has_send_buffer_space(&self, datagram_len: usize, send_buffer_size: usize) -> bool {
        let Some(total) = self
            .outgoing
            .memory_used()
            .checked_add(datagram_len)
            .and_then(|total| total.checked_add(size_of::<Datagram>()))
        else {
            return false;
        };

        total <= send_buffer_size
    }

    /// Drops the queued datagrams of more than `max_payload` bytes; whether
    /// any were dropped.
    ///
    /// So that a lower MTU leaves no datagram queued that can never be
    /// sent.
    pub(super) fn drop_oversized(&mut self, max_payload: usize) -> bool {
        let mut dropped_any = false;
        self.outgoing.queue.retain(|datagram| {
            let result = datagram.data.len() <= max_payload;
            if !result {
                self.outgoing.payload_bytes -= datagram.data.len();
                dropped_any = true;
            }
            result
        });
        dropped_any
    }

    /// Writes the oldest queued datagram as a frame into `buffer`, if it
    /// fits within `max_size` bytes of it, framing included; whether it was
    /// written.
    pub(super) fn write(&mut self, buffer: &mut Vec<u8>, max_size: usize) -> bool {
        let Some(datagram) = self.outgoing.pop_front() else {
            return false;
        };

        if buffer.len() + datagram.size(true) > max_size {
            // A smaller datagram queued behind could still fit; that is
            // left for later.
            self.outgoing.push_front(datagram);
            return false;
        }

        datagram.encode(true, buffer);
        true
    }

    /// The oldest datagram received and not read yet, if any.
    pub(super) fn recv(&mut self) -> Option<Bytes> {
        let datagram = self.incoming.pop_front()?;
        Some(datagram.data)
    }
}

/// A queue of datagrams and the bytes their payloads take.
#[derive(Default)]
pub(super) struct DatagramBuffer {
    queue: VecDeque<Datagram>,
    payload_bytes: usize,
}

impl DatagramBuffer {
    fn push_back(&mut self, datagram: Datagram) {
        self.payload_bytes += datagram.data.len();
        self.queue.push_back(datagram);
    }

    fn pop_front(&mut self) -> Option<Datagram> {
        let datagram = self.queue.pop_front()?;
        self.payload_bytes -= datagram.data.len();
        Some(datagram)
    }

    fn push_front(&mut self, datagram: Datagram) {
        self.payload_bytes += datagram.data.len();
        self.queue.push_front(datagram);
    }

    /// The memory the queue takes: the payloads and each datagram's own
    /// size.
    fn memory_used(&self) -> usize {
        self.payload_bytes
            .saturating_add(self.queue.len() * size_of::<Datagram>())
    }

    /// Whether the oldest datagram fits a 1-RTT packet's `max_size` bytes,
    /// framing included.
    pub(super) fn can_send_1rtt(&self, max_size: usize) -> bool {
        self.queue
            .front()
            .is_some_and(|datagram| datagram.size(true) <= max_size)
    }

    /// Whether no datagram is queued.
    pub(super) fn is_empty(&self) -> bool {
        self.queue.is_empty()
    }
}

/// Why a datagram could not be sent.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Error)]
pub enum Unsent {
    /// The peer takes no datagram frames.
    #[error("datagrams not supported by peer")]
    UnsupportedByPeer,
    /// Datagrams are switched off here.
    #[error("datagram support disabled")]
    Disabled,
    /// The datagram is larger than the connection can take now: than the
    /// path's MTU less the overhead, or than the peer's limit.
    #[error("datagram too large")]
    TooLarge,
    /// There is no room for it now; it is handed back.
    #[error("datagram send blocked")]
    Blocked(Bytes),
}

#[cfg(test)]
mod tests;
