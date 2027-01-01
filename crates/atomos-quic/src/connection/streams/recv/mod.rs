// SPDX-License-Identifier: Apache-2.0

//! Follows `quinn-proto`: `src/connection/streams/recv.rs`; a final size below
//! the data received refused before the assembler, `received_reset` gone,
//! `ReadError` and `ReadableError` named `Unread` and `Unreadable`.
//!
//! The receiving half of a stream: the data the peer sent on it, its
//! flow-control credit and its final size (RFC 9000 sections 3.2 and 4), and
//! the reads that hand its data to the application.

use std::collections::hash_map;
use std::fmt;
use std::mem;


use super::state::StreamRecv;
use super::{ClosedStream, Retransmits, ShouldTransmit, StreamId, StreamsState};
use crate::connection::assembler::{Assembler, Chunk, IllegalOrderedRead};
use crate::{TransportError, VarInt, frame, transport_error::reason};

/// The receiving half of one stream.
#[derive(Debug, Default)]
pub(super) struct Recv {
    // When a field is added or removed, `reinit` is to follow.
    /// Whether the stream still receives, or was reset by the peer.
    state: RecvState,
    /// The stream's data, as it arrived and as it has been read.
    pub(super) assembler: Assembler,
    /// The highest limit of the stream's data announced to the peer, in a
    /// `MAX_STREAM_DATA` frame or the transport parameters.
    sent_max_stream_data: u64,
    /// The highest offset the peer sent on the stream, plus one.
    pub(super) end: u64,
    /// Whether the application stopped reading the stream.
    pub(super) stopped: bool,
}

impl Recv {
    /// A receiving half whose peer may send `initial_max_data` bytes.
    pub(super) fn new(initial_max_data: u64) -> Self {
        Self {
            state: RecvState::default(),
            assembler: Assembler::new(),
            sent_max_stream_data: initial_max_data,
            end: 0,
            stopped: false,
        }
    }

    /// Returns the half to the state [`Recv::new`] makes, for another stream.
    pub(super) fn reinit(&mut self, initial_max_data: u64) {
        self.state = RecvState::default();
        self.assembler.reinit();
        self.sent_max_stream_data = initial_max_data;
        self.end = 0;
        self.stopped = false;
    }

    /// Takes a STREAM frame, with `received` the connection's data received
    /// so far and `max_data` its limit, and returns the bytes it adds to the
    /// connection's data received and whether it closed the stream (a FIN on
    /// a stopped stream).
    ///
    /// # Errors
    ///
    /// `FLOW_CONTROL_ERROR` where the frame passes the stream's or the
    /// connection's limit or the largest offset there is, `FINAL_SIZE_ERROR`
    /// where it contradicts a final size known or its FIN lies below data
    /// received (RFC 9000 sections 4.1 and 4.5).
    pub(super) fn ingest(
        &mut self,
        frame: frame::Stream,
        received: u64,
        max_data: u64,
    ) -> Result<(u64, bool), TransportError> {
        let frame::Stream {
            offset, fin, data, ..
        } = frame;
        let end = offset + data.len() as u64;
        if end >= 2u64.pow(62) {
            return Err(TransportError::FLOW_CONTROL_ERROR(
                reason::OFFSET_PAST_LIMIT,
            ));
        }

        if let Some(final_offset) = self.final_offset()
            && (end > final_offset || (fin && end != final_offset))
        {
            return Err(TransportError::FINAL_SIZE_ERROR(""));
        }
        // A final size below data received already is as wrong as one that
        // changes (RFC 9000 section 4.5), as `reset` holds for RESET_STREAM.
        if fin && end < self.end {
            return Err(TransportError::FINAL_SIZE_ERROR(
                reason::FINAL_SIZE_BELOW_RECEIVED,
            ));
        }

        let new_bytes = self.credit_consumed_by(end, received, max_data)?;

        // A stopped stream needs no more than its size, not its data.
        if fin
            && !self.stopped
            && let RecvState::Recv { size } = &mut self.state
        {
            *size = Some(end);
        }

        self.end = self.end.max(end);
        // A stopped stream stores no data and grants no more of the stream's
        // credit. Flow control has refused every byte past the window granted
        // from the prefix read, which bounds what the assembler holds.
        if !self.stopped {
            self.assembler.insert(offset, &data);
        }

        Ok((new_bytes, fin && self.stopped))
    }

    /// Stops the stream: drops its data, and returns the connection's credit
    /// its unread data held and whether a `STOP_SENDING` frame is to be sent.
    ///
    /// # Errors
    ///
    /// [`ClosedStream`] where it was stopped already.
    pub(super) fn stop(&mut self) -> Result<(u64, ShouldTransmit), ClosedStream> {
        if self.stopped {
            return Err(ClosedStream { _private: () });
        }

        self.stopped = true;
        self.assembler.clear();
        // The connection's credit for the data not read, unless a reset
        // returned it already: a second return would grow the window past
        // what the peer sent (quinn 6c69f9f4).
        let read_credits = match self.state {
            RecvState::ResetRecvd { .. } => 0,
            RecvState::Recv { .. } => self.end - self.assembler.bytes_read(),
        };
        // This may send a needless STOP_SENDING where all data has arrived,
        // which is hard to tell from a FIN received with data missing that
        // the peer may still retransmit, where STOP_SENDING helps.
        Ok((read_credits, ShouldTransmit(self.is_receiving())))
    }

    /// The limit to announce in a `MAX_STREAM_DATA` frame -- the end of the
    /// prefix read whole plus `stream_receive_window` -- and whether it moved
    /// far enough to be worth a frame of its own; otherwise it is only sent
    /// again where an earlier frame was lost.
    ///
    /// The limit follows the prefix read whole rather than the count of bytes
    /// read, which unordered reads may take past a gap: so the data held never
    /// spans more than the window (REQ-QUIC-4).
    pub(super) fn max_stream_data(&mut self, stream_receive_window: u64) -> (u64, ShouldTransmit) {
        let max_stream_data = self.assembler.consumed_prefix() + stream_receive_window;

        // An update is announced once it is a fraction of the window, so that
        // a larger window needs fewer; any fixed step smaller than the window
        // would do, without stalling the stream.
        let difference = max_stream_data.saturating_sub(self.sent_max_stream_data);
        let transmit = self.can_send_flow_control() && difference >= (stream_receive_window / 8);
        (max_stream_data, ShouldTransmit(transmit))
    }

    /// Records that a `MAX_STREAM_DATA` frame announcing `sent_value` was
    /// sent, which holds back further ones until the frame is lost or the
    /// window grows.
    pub(super) fn record_sent_max_stream_data(&mut self, sent_value: u64) {
        if sent_value > self.sent_max_stream_data {
            self.sent_max_stream_data = sent_value;
        }
    }

    /// Whether the stream's final size is unknown, as it is until a reset or
    /// a FIN arrives.
    ///
    /// The peer may then still profit from the stream's flow-control updates,
    /// and the stream may yet use the connection's credit, even where it is
    /// stopped.
    pub(super) fn final_offset_unknown(&self) -> bool {
        matches!(self.state, RecvState::Recv { size: None })
    }

    /// Whether the stream's flow-control updates are to be sent: not where
    /// the peer sent the whole stream already, nor where it is stopped.
    pub(super) fn can_send_flow_control(&self) -> bool {
        self.final_offset_unknown() && !self.stopped
    }

    /// Whether the peer's data is still taken.
    pub(super) fn is_receiving(&self) -> bool {
        matches!(self.state, RecvState::Recv { .. })
    }

    /// The stream's final size, where known.
    fn final_offset(&self) -> Option<u64> {
        match self.state {
            RecvState::Recv { size } => size,
            RecvState::ResetRecvd { size, .. } => Some(size),
        }
    }

    /// Takes a `RESET_STREAM` frame, with `received` the connection's data
    /// received so far and `max_data` its limit; returns `false` where the
    /// stream was reset already.
    ///
    /// # Errors
    ///
    /// `FINAL_SIZE_ERROR` where the final size contradicts one known or lies
    /// below data received, `FLOW_CONTROL_ERROR` where it passes a limit (RFC
    /// 9000 sections 4.5 and 19.4).
    pub(super) fn reset(
        &mut self,
        error_code: VarInt,
        final_offset: VarInt,
        received: u64,
        max_data: u64,
    ) -> Result<bool, TransportError> {
        if let Some(offset) = self.final_offset() {
            if offset != final_offset.into_inner() {
                return Err(TransportError::FINAL_SIZE_ERROR(reason::FINAL_SIZE_CHANGED));
            }
        } else if self.end > u64::from(final_offset) {
            return Err(TransportError::FINAL_SIZE_ERROR(
                reason::FINAL_SIZE_BELOW_RECEIVED,
            ));
        }
        // A reset repeated -- as loss recovery repeats it until acknowledged
        // (RFC 9000 section 13.3) -- of the size known is taken once: its
        // credit was counted by the first, and the window it returned may
        // have gone to other streams since (quinn 815162be).
        if matches!(self.state, RecvState::ResetRecvd { .. }) {
            return Ok(false);
        }
        self.credit_consumed_by(final_offset.into(), received, max_data)?;

        self.state = RecvState::ResetRecvd {
            size: final_offset.into(),
            error_code,
        };
        // Dropping the data makes later reads fail at once, so that they
        // return no credit beside what the reset returned.
        self.assembler.clear();
        Ok(true)
    }

    /// The connection's credit that data up to `offset` uses, beyond what the
    /// stream used already.
    ///
    /// # Errors
    ///
    /// `FLOW_CONTROL_ERROR` where `offset` passes the stream's limit or the
    /// connection's, `max_data`, given `received` (RFC 9000 section 4.1).
    fn credit_consumed_by(
        &self,
        offset: u64,
        received: u64,
        max_data: u64,
    ) -> Result<u64, TransportError> {
        let new_bytes = offset.saturating_sub(self.end);
        if offset > self.sent_max_stream_data
            || received
                .checked_add(new_bytes)
                .is_none_or(|total| total > max_data)
        {
            return Err(TransportError::FLOW_CONTROL_ERROR(""));
        }

        Ok(new_bytes)
    }
}

/// The reads of a stream that [`RecvStream::read()`][crate::RecvStream::read]
/// starts.
///
/// ### Finalisation
///
/// The bytes read return their flow-control credit to the peer only when
/// [`Self::release()`] is called or this is dropped. [`Self::release()`]
/// says whether a packet is to be sent for it, which dropping does not.
///
/// Where this is leaked, the peer stays blocked on the stream until another
/// read of it.
pub struct Chunks<'a> {
    /// The stream read.
    id: StreamId,
    /// Whether the reads take the stream in order.
    ordered: bool,
    /// The connection's streams, from which the stream's half is taken while
    /// it is read.
    streams: &'a mut StreamsState,
    /// The frames the connection is to send.
    pending: &'a mut Retransmits,
    /// What the reads have come to.
    state: ChunksState,
    /// The bytes read so far.
    read: u64,
}

impl fmt::Debug for Chunks<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Chunks")
            .field("id", &self.id)
            .field("ordered", &self.ordered)
            .field("read", &self.read)
            .finish_non_exhaustive()
    }
}

impl<'a> Chunks<'a> {
    /// Starts the reads of stream `id`, in order or as the data comes.
    ///
    /// # Errors
    ///
    /// [`Unreadable::ClosedStream`] where the stream is not open for
    /// reading or was stopped, [`Unreadable::IllegalOrderedRead`] where an
    /// ordered read follows unordered ones.
    pub(super) fn new(
        id: StreamId,
        ordered: bool,
        streams: &'a mut StreamsState,
        pending: &'a mut Retransmits,
    ) -> Result<Self, Unreadable> {
        let hash_map::Entry::Occupied(entry) = streams.recv.entry(id) else {
            return Err(Unreadable::ClosedStream);
        };
        let mut recv = match entry.remove() {
            Some(stream) => stream.into_inner(),
            None => Box::new(Recv::new(streams.stream_receive_window)),
        };
        let refused = if recv.stopped {
            Err(Unreadable::ClosedStream)
        } else {
            recv.assembler
                .ensure_ordering(ordered)
                .map_err(Unreadable::from)
        };
        if let Err(error) = refused {
            // The stream's half goes back, kept for the reads that may follow.
            streams.recv.insert(id, Some(StreamRecv::Open(recv)));
            return Err(error);
        }

        Ok(Self {
            id,
            ordered,
            streams,
            pending,
            state: ChunksState::Readable(recv),
            read: 0,
        })
    }

    /// The next run of the stream's data, at most `max_length` bytes; `None`
    /// where the stream is finished and read whole.
    ///
    /// [`Self::release()`] is to follow the last.
    ///
    /// # Errors
    ///
    /// [`Unread::Blocked`] where no data waits, [`Unread::Reset`] where
    /// the peer reset the stream.
    pub fn next(&mut self, max_length: usize) -> Result<Option<Chunk>, Unread> {
        // The half is taken out while it is read, and put back unless the
        // stream ends here.
        let mut recv = match mem::replace(&mut self.state, ChunksState::Finalised) {
            ChunksState::Readable(recv) => recv,
            ChunksState::Reset(error_code) => {
                self.state = ChunksState::Reset(error_code);
                return Err(Unread::Reset(error_code));
            }
            ended @ (ChunksState::Finished | ChunksState::Finalised) => {
                self.state = ended;
                return Ok(None);
            }
        };

        if let Some(chunk) = recv.assembler.read(max_length, self.ordered) {
            self.read += chunk.bytes.len() as u64;
            self.state = ChunksState::Readable(recv);
            return Ok(Some(chunk));
        }

        let (next, outcome) = match recv.state {
            RecvState::ResetRecvd { error_code, .. } => {
                debug_assert_eq!(
                    self.read, 0,
                    "a reset drops the stream's data before any read can take it"
                );
                (
                    ChunksState::Reset(error_code),
                    Err(Unread::Reset(error_code)),
                )
            }
            RecvState::Recv { size }
                if size == Some(recv.end) && recv.assembler.bytes_read() == recv.end =>
            {
                (ChunksState::Finished, Ok(None))
            }
            // No state of its own for a blocked stream: another read retraces
            // these steps, and nothing can arrive while this exists.
            RecvState::Recv { .. } => {
                self.state = ChunksState::Readable(recv);
                return Err(Unread::Blocked);
            }
        };
        self.state = next;
        self.streams
            .stream_recv_freed(self.id, StreamRecv::Open(recv));
        outcome
    }

    /// Returns the flow-control credit of the bytes read to the peer.
    ///
    /// Where [`ShouldTransmit::should_transmit()`] is `true`, a packet is to
    /// tell the peer that the stream is unblocked: call
    /// [`Connection::poll_transmit()`][crate::Connection::poll_transmit] and
    /// send what it returns as soon as is reasonable.
    pub fn release(mut self) -> ShouldTransmit {
        self.return_credit()
    }

    /// [`Self::release()`], which dropping also calls; after the first call
    /// it does nothing.
    fn return_credit(&mut self) -> ShouldTransmit {
        let state = mem::replace(&mut self.state, ChunksState::Finalised);
        if matches!(state, ChunksState::Finalised) {
            return ShouldTransmit(false);
        }

        // A stream finished or reset and freed by `next` gives the peer
        // another stream once the application knows of it.
        let mut should_transmit = self.streams.queue_max_stream_id(self.pending);

        // A stream not finished may need more of its own credit.
        if let ChunksState::Readable(mut recv) = state {
            let (_, max_stream_data) = recv.max_stream_data(self.streams.stream_receive_window);
            should_transmit |= max_stream_data.0;
            if max_stream_data.0 {
                self.pending.max_stream_data.insert(self.id);
            }
            // The stream's half goes back for the reads that follow.
            self.streams
                .recv
                .insert(self.id, Some(StreamRecv::Open(recv)));
        }

        // The connection's credit for the data read, whatever the state.
        let max_data = self.streams.add_read_credits(self.read);
        self.pending.max_data |= max_data.0;
        should_transmit |= max_data.0;
        ShouldTransmit(should_transmit)
    }
}

impl Drop for Chunks<'_> {
    fn drop(&mut self) {
        let _ = self.return_credit();
    }
}

/// What the reads of a [`Chunks`] have come to.
enum ChunksState {
    /// The stream may hold more data; its half is held while it is read.
    Readable(Box<Recv>),
    /// The peer reset the stream with this code.
    Reset(VarInt),
    /// The stream was read whole.
    Finished,
    /// The credit of the reads was returned.
    Finalised,
}

atomos_error::error! {
    /// Why a read of a stream gave no data.
    #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub enum Unread {
        /// No more data is currently available on this stream.
        ///
        /// Where more arrives, a `StreamEvent::Readable` says so, and the read
        /// may be tried again.
        #[error("no data of the stream has arrived to read yet")]
        Blocked,
        /// The peer abandoned the stream, with an application's error code.
        #[error("the peer reset the stream with application error code {0}")]
        Reset(VarInt),
    }
}

atomos_error::error! {
    /// Why the reads of a stream could not start.
    #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub enum Unreadable {
        /// The stream has not been opened, or was stopped, finished or reset
        /// already.
        #[error(
            "the stream is not open for reading: never opened, or stopped, finished or reset already"
        )]
        ClosedStream,
        /// An ordered read was asked of a stream read unordered before.
        ///
        /// An unordered read leaves gaps in what has been read, which an ordered
        /// read cannot cross.
        #[error("an ordered read cannot follow an unordered one on the same stream")]
        IllegalOrderedRead,
    }
}

impl From<IllegalOrderedRead> for Unreadable {
    fn from(_: IllegalOrderedRead) -> Self {
        Self::IllegalOrderedRead
    }
}

/// Whether a stream still receives, or was reset by the peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RecvState {
    /// Receiving; the final size where a FIN told it.
    Recv { size: Option<u64> },
    /// Reset by the peer with its final size and its code.
    ResetRecvd { size: u64, error_code: VarInt },
}

impl Default for RecvState {
    fn default() -> Self {
        Self::Recv { size: None }
    }
}

#[cfg(test)]
mod tests;
