// SPDX-License-Identifier: Apache-2.0

//! Follows `quinn-proto`: `src/connection/streams/state.rs`; the rejection of
//! 0-RTT, tracing and `FxHashMap` gone -- `atomos_lookup`'s keyed `Lookup` in
//! its place, as no peer's stream IDs flood a keyed hash -- the arms upstream
//! held unreachable answered.
//!
//! The state of a connection's streams: each stream's two halves, the
//! limits on how many the peer may open, the connection's flow control both
//! ways, and the frames that carry them (RFC 9000 sections 2 to 4 and 19).

use std::collections::VecDeque;
use std::mem;

use atomos_lookup::{Entry, Lookup};
use bytes::BufMut;

use super::{
    PendingStreamsQueue, Recv, Retransmits, Send, SendState, ShouldTransmit, StreamEvent,
    StreamHalf, ThinRetransmits,
};
use crate::coding::WriteCoded;
use crate::connection::stats::FrameStats;
use crate::frame::{self, FrameStruct, StreamMetaVec};
use crate::transport_error::reason;
use crate::transport_parameters::TransportParameters;
use crate::{Dir, MAX_STREAM_COUNT, Side, StreamId, TransportError, VarInt};

/// A receiving half kept for reuse.
#[derive(Debug)]
pub(super) enum StreamRecv {
    /// A half ready for a stream the peer may open.
    Free(Box<Recv>),
    /// A half of a stream that is open.
    Open(Box<Recv>),
}

impl StreamRecv {
    /// The half, where its stream is open.
    pub(super) fn as_open_recv(&self) -> Option<&Recv> {
        match self {
            Self::Open(recv) => Some(recv),
            Self::Free(_) => None,
        }
    }

    /// The half to change, where its stream is open.
    pub(super) fn as_open_recv_mut(&mut self) -> Option<&mut Recv> {
        match self {
            Self::Open(recv) => Some(recv),
            Self::Free(_) => None,
        }
    }

    /// The half, open or free, to read.
    #[cfg(any(test, feature = "harness"))]
    fn half(&self) -> &Recv {
        match self {
            Self::Free(recv) | Self::Open(recv) => recv,
        }
    }

    /// The half, open or free.
    #[expect(
        clippy::unnecessary_box_returns,
        reason = "the half moves boxed from slot to slot, which keeps the map of streams small"
    )]
    pub(super) fn into_inner(self) -> Box<Recv> {
        match self {
            Self::Free(recv) | Self::Open(recv) => recv,
        }
    }

    /// The half returned to its first state for another stream whose peer
    /// may send `initial_max_data` bytes.
    pub(super) fn free(self, initial_max_data: u64) -> Self {
        let mut recv = self.into_inner();
        recv.reinit(initial_max_data);
        Self::Free(recv)
    }
}

/// The state of a connection's streams.
pub(crate) struct StreamsState {
    /// The side this endpoint plays.
    pub(super) side: Side,
    /// The send halves of the streams open, or which the peer may open at
    /// once; `None` until a half is used.
    pub(super) send: Lookup<StreamId, Option<Box<Send>>>,
    /// The receiving halves of the same streams.
    pub(super) recv: Lookup<StreamId, Option<StreamRecv>>,
    /// Receiving halves kept for reuse.
    pub(super) free_recv: Vec<StreamRecv>,
    /// The index of the next stream this endpoint opens, by direction.
    pub(super) next: [u64; 2],
    /// The most streams this endpoint may open over the connection's life so
    /// far, by direction.
    pub(super) max: [u64; 2],
    /// The most streams the peer may open over the connection's life so far,
    /// by direction.
    pub(super) max_remote: [u64; 2],
    /// The `max_remote` sent to the peer last, in a `MAX_STREAMS` frame.
    sent_max_remote: [u64; 2],
    /// The streams the peer may open and which are not wholly closed, by
    /// direction.
    pub(super) allocated_remote_count: [u64; 2],
    /// The number of streams the peer may have open at once, by direction;
    /// below `allocated_remote_count` after `set_max_concurrent` lowered it.
    max_concurrent_remote_count: [u64; 2],
    /// The index of the lowest stream of the peer's it has not opened yet,
    /// by direction.
    pub(super) next_remote: [u64; 2],
    /// Whether the peer opened streams the application does not know of yet,
    /// by direction.
    opened: [bool; 2],
    /// The index of the next stream of the peer's to tell the application
    /// of, by direction.
    pub(super) next_reported_remote: [u64; 2],
    /// The number of send halves; unlike `send.len()`, without the streams
    /// the peer may open but has not.
    pub(super) send_streams: usize,
    /// The streams with data to send, by priority.
    pub(super) pending: PendingStreamsQueue,
    /// What the application is to learn of the streams.
    events: VecDeque<StreamEvent>,
    /// The streams a write found blocked by the connection's flow control or
    /// the send window.
    pub(super) connection_blocked: Vec<StreamId>,
    /// The connection's limit of data to send, set by the peer.
    pub(super) max_data: u64,
    /// The connection's receive window.
    receive_window: u64,
    /// The connection's limit of data to receive, sent in `MAX_DATA` frames.
    local_max_data: u64,
    /// The `MAX_DATA` value last queued to be sent.
    sent_max_data: VarInt,
    /// The sum of the send streams' offsets.
    pub(super) data_sent: u64,
    /// The sum of the receiving streams' highest offsets, gaps included.
    data_recvd: u64,
    /// The data written and kept in send buffers, acknowledged data among it.
    pub(super) buffered_data: u64,
    /// The most `buffered_data` may grow to; below it after the window was
    /// lowered.
    pub(super) send_window: u64,
    /// The data the peer may send on a stream beyond its prefix read whole.
    pub(super) stream_receive_window: u64,
    /// The peer's limit on a unidirectional stream it receives.
    initial_max_stream_data_uni: VarInt,
    /// The peer's limit on a bidirectional stream it opened.
    initial_max_stream_data_bidi_local: VarInt,
    /// The peer's limit on a bidirectional stream this endpoint opened.
    initial_max_stream_data_bidi_remote: VarInt,
    /// The part of a lowered receive window that `local_max_data` has yet to
    /// give up.
    receive_window_shrink_debt: u64,
    /// The `max_data` for which a `DATA_BLOCKED` frame was queued last; a new
    /// frame waits until the peer raises the limit.
    pub(super) data_blocked_limit: Option<u64>,
}

impl StreamsState {
    /// The streams of a connection on `side`: the peer may open
    /// `max_remote_uni` and `max_remote_bi` streams at once and send
    /// `receive_window` bytes over all of them and `stream_receive_window`
    /// on each, and this endpoint buffers `send_window` bytes of its own.
    pub(crate) fn new(
        side: Side,
        max_remote_uni: VarInt,
        max_remote_bi: VarInt,
        send_window: u64,
        receive_window: VarInt,
        stream_receive_window: VarInt,
    ) -> Self {
        let mut this = Self {
            side,
            send: Lookup::new(),
            recv: Lookup::new(),
            free_recv: Vec::new(),
            next: [0, 0],
            max: [0, 0],
            max_remote: [max_remote_bi.into(), max_remote_uni.into()],
            sent_max_remote: [max_remote_bi.into(), max_remote_uni.into()],
            allocated_remote_count: [max_remote_bi.into(), max_remote_uni.into()],
            max_concurrent_remote_count: [max_remote_bi.into(), max_remote_uni.into()],
            next_remote: [0, 0],
            opened: [false, false],
            next_reported_remote: [0, 0],
            send_streams: 0,
            pending: PendingStreamsQueue::new(),
            events: VecDeque::new(),
            connection_blocked: Vec::new(),
            max_data: 0,
            receive_window: receive_window.into(),
            local_max_data: receive_window.into(),
            sent_max_data: receive_window,
            data_sent: 0,
            data_recvd: 0,
            buffered_data: 0,
            send_window,
            stream_receive_window: stream_receive_window.into(),
            initial_max_stream_data_uni: 0u32.into(),
            initial_max_stream_data_bidi_local: 0u32.into(),
            initial_max_stream_data_bidi_remote: 0u32.into(),
            receive_window_shrink_debt: 0,
            data_blocked_limit: None,
        };

        for dir in Dir::iter() {
            for index in 0..this.max_remote[dir as usize] {
                this.insert(true, StreamId::new(!side, dir, index));
            }
        }

        this
    }

    /// Takes the peer's transport parameters: its limits of streams and of
    /// data.
    pub(crate) fn set_params(&mut self, params: &TransportParameters) {
        self.initial_max_stream_data_uni = params.initial_max_stream_data_uni;
        self.initial_max_stream_data_bidi_local = params.initial_max_stream_data_bidi_local;
        self.initial_max_stream_data_bidi_remote = params.initial_max_stream_data_bidi_remote;
        self.max[Dir::Bi as usize] = params.initial_max_streams_bidi.into();
        self.max[Dir::Uni as usize] = params.initial_max_streams_uni.into();
        self.received_max_data(params.initial_max_data);
        for index in 0..self.max_remote[Dir::Bi as usize] {
            let id = StreamId::new(!self.side, Dir::Bi, index);
            if let Some(stream) = self.send.get_mut(&id).and_then(|stream| stream.as_mut()) {
                stream.max_data = params.initial_max_stream_data_bidi_local.into();
            }
        }
    }

    /// Makes room for at least the peer's whole window of streams in
    /// direction `dir`, and moves the window where it may.
    fn ensure_remote_streams(&mut self, dir: Dir) {
        let new_count = self.max_concurrent_remote_count[dir as usize]
            .saturating_sub(self.allocated_remote_count[dir as usize]);
        for index in 0..new_count {
            let id = StreamId::new(!self.side, dir, self.max_remote[dir as usize] + index);
            self.insert(true, id);
        }
        self.allocated_remote_count[dir as usize] += new_count;
        self.max_remote[dir as usize] += new_count;
    }

    /// Takes a STREAM frame, and returns whether a `MAX_DATA` frame is to be
    /// sent.
    ///
    /// # Errors
    ///
    /// `STREAM_STATE_ERROR` or `STREAM_LIMIT_ERROR` where the frame names a
    /// stream the peer may not send on, and the flow-control and final-size
    /// errors of the stream's receiving half.
    pub(crate) fn received(
        &mut self,
        frame: frame::Stream,
    ) -> Result<ShouldTransmit, TransportError> {
        let id = frame.id;
        self.validate_receive_id(id)?;

        let Some(stream) = self
            .recv
            .get_mut(&id)
            .map(get_or_insert_recv(self.stream_receive_window))
        else {
            return Ok(ShouldTransmit(false));
        };

        if !stream.is_receiving() {
            return Ok(ShouldTransmit(false));
        }

        let (new_bytes, closed) = stream.ingest(frame, self.data_recvd, self.local_max_data)?;
        self.data_recvd = self.data_recvd.saturating_add(new_bytes);

        if !stream.stopped {
            self.on_stream_frame(true, id);
            return Ok(ShouldTransmit(false));
        }

        // A stopped stream closes at once on its FIN.
        if closed && let Some(stream) = self.recv.remove(&id).flatten() {
            self.stream_recv_freed(id, stream);
        }

        // A stopped stream buffers no data, so its credit returns at once.
        Ok(self.add_read_credits(new_bytes))
    }

    /// Takes a `RESET_STREAM` frame, and returns whether a `MAX_DATA` frame is
    /// to be sent.
    ///
    /// # Errors
    ///
    /// `STREAM_STATE_ERROR` or `STREAM_LIMIT_ERROR` where the frame names a
    /// stream the peer may not send on, and the flow-control and final-size
    /// errors of the stream's receiving half.
    pub(crate) fn received_reset(
        &mut self,
        frame: frame::ResetStream,
    ) -> Result<ShouldTransmit, TransportError> {
        let frame::ResetStream {
            id,
            error_code,
            final_offset,
        } = frame;
        self.validate_receive_id(id)?;

        let Some(stream) = self
            .recv
            .get_mut(&id)
            .map(get_or_insert_recv(self.stream_receive_window))
        else {
            return Ok(ShouldTransmit(false));
        };

        if !stream.reset(
            error_code,
            final_offset,
            self.data_recvd,
            self.local_max_data,
        )? {
            // A reset received before.
            return Ok(ShouldTransmit(false));
        }
        let bytes_read = stream.assembler.bytes_read();
        let stopped = stream.stopped;
        let end = stream.end;
        // A stopped stream returned its credit up to its highest offset.
        let credited = if stopped { end } else { bytes_read };
        if stopped && let Some(stream) = self.recv.remove(&id).flatten() {
            // A stopped stream goes at once on a reset.
            self.stream_recv_freed(id, stream);
        }
        self.on_stream_frame(!stopped, id);

        // The connection's flow control: the final size uses the credit of
        // every byte up to it, received or not.
        let final_offset = u64::from(final_offset);
        if credited == final_offset {
            return Ok(ShouldTransmit(false));
        }
        // `credited` is at most `end`, which is at most the final size.
        self.data_recvd = self
            .data_recvd
            .saturating_add(final_offset.saturating_sub(end));
        Ok(self.add_read_credits(final_offset.saturating_sub(credited)))
    }

    /// Takes a `STOP_SENDING` frame for stream `id` with the peer's
    /// `error_code`.
    pub(crate) fn received_stop_sending(
        &mut self,
        id: StreamId,
        error_code: VarInt,
    ) -> Result<(), TransportError> {
        // A stream of the peer's past the limit this endpoint gave is one
        // the peer may not name (RFC 9000 section 4.6).
        if id.initiator() != self.side && id.index() >= self.max_remote[id.dir() as usize] {
            return Err(TransportError::STREAM_LIMIT_ERROR(
                reason::STOP_SENDING_BEYOND_LIMIT,
            ));
        }
        let max_send_data = self.max_send_data(id);
        let Some(stream) = self
            .send
            .get_mut(&id)
            .map(get_or_insert_send(max_send_data))
        else {
            return Ok(());
        };

        if stream.try_stop(error_code) {
            self.events
                .push_back(StreamEvent::Stopped { id, error_code });
            self.on_stream_frame(false, id);
        }
        Ok(())
    }

    /// Takes the acknowledgement of a `RESET_STREAM` frame this endpoint sent
    /// for stream `id`, which frees the stream's send half.
    pub(crate) fn reset_acked(&mut self, id: StreamId) {
        if let Entry::Occupied(entry) = self.send.entry(id)
            && let Some(SendState::ResetSent) = entry.get().as_ref().map(|stream| stream.state)
        {
            entry.remove_entry();
            self.stream_freed(id, StreamHalf::Send);
        }
    }

    /// Whether any stream has data to send, control frames apart.
    pub(crate) fn can_send_stream_data(&self) -> bool {
        // A reset stream may stay among the pending ones, but sends no STREAM
        // frame.
        self.pending.iter().any(|stream| {
            self.send
                .get(&stream.id)
                .and_then(|stream| stream.as_ref())
                .is_some_and(|stream| !stream.is_reset())
        })
    }

    /// Whether `MAX_STREAM_DATA` frames could be sent for stream `id`.
    pub(crate) fn can_send_flow_control(&self, id: StreamId) -> bool {
        self.recv
            .get(&id)
            .and_then(|stream| stream.as_ref())
            .and_then(StreamRecv::as_open_recv)
            .is_some_and(Recv::can_send_flow_control)
    }

    /// Whether a `DATA_BLOCKED` frame could be sent.
    pub(crate) fn can_send_data_blocked(&self) -> bool {
        self.data_blocked_limit == Some(self.max_data)
    }

    /// The limit to send in a `STREAM_DATA_BLOCKED` frame for stream `id`,
    /// where one could be sent: `None` where the stream is no longer
    /// writable, the peer stopped it, or the peer raised the limit since the
    /// frame was queued.
    pub(crate) fn stream_data_blocked_limit(&self, id: StreamId) -> Option<u64> {
        let stream = self.send.get(&id)?.as_ref()?;
        stream.data_blocked_limit.filter(|&limit| {
            stream.is_writable() && stream.stop_reason.is_none() && limit == stream.max_data
        })
    }

    /// Writes the streams' control frames that `pending` queues and
    /// `max_size` leaves room for into `buffer`, recording them in
    /// `retransmits` and `stats`.
    pub(in crate::connection) fn write_control_frames(
        &mut self,
        buffer: &mut Vec<u8>,
        pending: &mut Retransmits,
        retransmits: &mut ThinRetransmits,
        stats: &mut FrameStats,
        max_size: usize,
    ) {
        self.write_resets(buffer, pending, retransmits, stats, max_size);

        // STOP_SENDING
        while buffer.len() + frame::StopSending::SIZE_BOUND < max_size {
            let Some(frame) = pending.stop_sending.pop() else {
                break;
            };
            // STOP_SENDING may be due for a stream whose state is gone: a
            // stopped stream is dropped on its FIN, while the peer may still
            // have much data to send again or still to send.
            frame.encode(buffer);
            retransmits.get_or_create().stop_sending.push(frame);
            stats.stop_sending += 1;
        }

        // MAX_DATA
        if pending.max_data && buffer.len() + 9 < max_size {
            pending.max_data = false;

            // `local_max_data` may grow past what a VarInt holds; a frame
            // carries at most its largest value.
            let max = VarInt::try_from(self.local_max_data).unwrap_or(VarInt::MAX);

            if max > self.sent_max_data {
                // Holds back further `MAX_DATA` frames until this one is lost
                // or the window grows.
                self.sent_max_data = max;
            }

            retransmits.get_or_create().max_data = true;
            buffer.write(frame::FrameType::MAX_DATA);
            buffer.write(max);
            stats.max_data += 1;
        }

        self.write_max_stream_data(buffer, pending, retransmits, stats, max_size);

        // MAX_STREAMS
        for dir in Dir::iter() {
            if !pending.max_stream_id[dir as usize] || buffer.len() + 9 >= max_size {
                continue;
            }

            pending.max_stream_id[dir as usize] = false;
            retransmits.get_or_create().max_stream_id[dir as usize] = true;
            self.sent_max_remote[dir as usize] = self.max_remote[dir as usize];
            buffer.write(match dir {
                Dir::Uni => frame::FrameType::MAX_STREAMS_UNI,
                Dir::Bi => frame::FrameType::MAX_STREAMS_BIDI,
            });
            buffer.write_var(self.max_remote[dir as usize]);
            match dir {
                Dir::Uni => stats.max_streams_uni += 1,
                Dir::Bi => stats.max_streams_bidi += 1,
            }
        }

        self.write_blocked(buffer, pending, retransmits, stats, max_size);
    }

    /// Writes the queued `RESET_STREAM` frames, as `write_control_frames`.
    fn write_resets(
        &mut self,
        buffer: &mut Vec<u8>,
        pending: &mut Retransmits,
        retransmits: &mut ThinRetransmits,
        stats: &mut FrameStats,
        max_size: usize,
    ) {
        while buffer.len() + frame::ResetStream::SIZE_BOUND < max_size {
            let Some((id, error_code)) = pending.reset_stream.pop() else {
                break;
            };
            let Some(stream) = self.send.get_mut(&id).and_then(|stream| stream.as_mut()) else {
                continue;
            };
            // A stream's offset never passes the peer's limit, which a VarInt
            // carried, so the largest VarInt is never taken.
            let final_offset = VarInt::try_from(stream.offset()).unwrap_or(VarInt::MAX);
            retransmits
                .get_or_create()
                .reset_stream
                .push((id, error_code));
            frame::ResetStream {
                id,
                error_code,
                final_offset,
            }
            .encode(buffer);
            stats.reset_stream += 1;
        }
    }

    /// Writes the queued `MAX_STREAM_DATA` frames, as `write_control_frames`.
    fn write_max_stream_data(
        &mut self,
        buffer: &mut Vec<u8>,
        pending: &mut Retransmits,
        retransmits: &mut ThinRetransmits,
        stats: &mut FrameStats,
        max_size: usize,
    ) {
        while buffer.len() + 17 < max_size {
            // The lowest stream first: the frames that fit go out in the
            // order of their streams.
            let Some(id) = pending.max_stream_data.pop_first() else {
                break;
            };
            let Some(stream) = self
                .recv
                .get_mut(&id)
                .and_then(|stream| stream.as_mut())
                .and_then(StreamRecv::as_open_recv_mut)
            else {
                continue;
            };
            if !stream.can_send_flow_control() {
                continue;
            }
            retransmits.get_or_create().max_stream_data.insert(id);

            let (max, _) = stream.max_stream_data(self.stream_receive_window);
            stream.record_sent_max_stream_data(max);

            buffer.write(frame::FrameType::MAX_STREAM_DATA);
            buffer.write(id);
            buffer.write_var(max);
            stats.max_stream_data += 1;
        }
    }

    /// Writes the queued `DATA_BLOCKED` and `STREAM_DATA_BLOCKED` frames, as
    /// `write_control_frames`.
    fn write_blocked(
        &self,
        buffer: &mut Vec<u8>,
        pending: &mut Retransmits,
        retransmits: &mut ThinRetransmits,
        stats: &mut FrameStats,
        max_size: usize,
    ) {
        if pending.data_blocked && buffer.len() + 9 < max_size {
            pending.data_blocked = false;
            // The peer may have raised the limit since the frame was queued.
            if self.can_send_data_blocked() {
                retransmits.get_or_create().data_blocked = true;
                buffer.write(frame::FrameType::DATA_BLOCKED);
                buffer.write_var(self.max_data);
                stats.data_blocked += 1;
            }
        }

        while buffer.len() + 17 < max_size {
            // The lowest stream first, as `write_max_stream_data`.
            let Some(id) = pending.stream_data_blocked.pop_first() else {
                break;
            };
            let Some(limit) = self.stream_data_blocked_limit(id) else {
                continue;
            };
            retransmits.get_or_create().stream_data_blocked.insert(id);

            buffer.write(frame::FrameType::STREAM_DATA_BLOCKED);
            buffer.write(id);
            buffer.write_var(limit);
            stats.stream_data_blocked += 1;
        }
    }

    /// Writes STREAM frames of the streams with data to send into `buffer`
    /// up to `max_buffer_size`, the stream of the highest priority first, and
    /// with `fair` the streams of one priority in turn; returns what each
    /// frame carried.
    pub(crate) fn write_stream_frames(
        &mut self,
        buffer: &mut Vec<u8>,
        max_buffer_size: usize,
        fair: bool,
    ) -> StreamMetaVec {
        let mut stream_frames = StreamMetaVec::new();
        while buffer.len() + frame::Stream::SIZE_BOUND < max_buffer_size {
            // The stream of the highest priority with data to send; it goes
            // back below where it has data left after this frame.
            let Some(stream) = self.pending.pop() else {
                break;
            };

            let id = stream.id;

            let Some(stream) = self.send.get_mut(&id).and_then(|stream| stream.as_mut()) else {
                // The stream was reset with data pending, and the reset
                // acknowledged.
                continue;
            };

            // A reset stream stays pending until the peer acknowledges the
            // reset, but sends no STREAM frame.
            if stream.is_reset() {
                continue;
            }

            // With the stream known, the size of its ID is too.
            let max_buffer_size = max_buffer_size - buffer.len() - 1 - VarInt::size(id.into());
            let (offsets, encode_length) = stream.pending.poll_transmit(max_buffer_size);
            let fin = offsets.end == stream.pending.offset()
                && matches!(stream.state, SendState::DataSent { .. });
            if fin {
                stream.fin_pending = false;
            }

            if stream.is_pending() {
                // A stream with data left goes back, its priority as it is
                // now; with fairness, after the others of its priority.
                if fair {
                    self.pending.push_pending(id, stream.priority);
                } else {
                    self.pending.reinsert_pending(id, stream.priority);
                }
            }

            let meta = frame::StreamMeta { id, offsets, fin };
            meta.encode(encode_length, buffer);

            // The range may lie in several pieces of the send buffer, each
            // copied in turn until the buffer yields none of it.
            let mut start = meta.offsets.start;
            loop {
                let data = stream.pending.get(start..meta.offsets.end);
                if data.is_empty() {
                    break;
                }
                start += data.len() as u64;
                buffer.put_slice(data);
            }
            stream_frames.push(meta);
        }

        stream_frames
    }

    /// Tells the application of the streams the peer opened by sending on
    /// `stream`, and with `notify_readable` that it may be read.
    fn on_stream_frame(&mut self, notify_readable: bool, stream: StreamId) {
        if stream.initiator() == self.side {
            // Of a stream this endpoint opened, only its data is news.
            if notify_readable {
                self.events.push_back(StreamEvent::Readable { id: stream });
            }
            return;
        }
        let next = &mut self.next_remote[stream.dir() as usize];
        if stream.index() >= *next {
            if stream.index() > self.max_remote[stream.dir() as usize] {
                return;
            }
            *next = stream.index() + 1;
            self.opened[stream.dir() as usize] = true;
        } else if notify_readable {
            self.events.push_back(StreamEvent::Readable { id: stream });
        }
    }

    /// Takes the acknowledgement of a STREAM frame this endpoint sent.
    pub(crate) fn received_ack_of(&mut self, frame: frame::StreamMeta) {
        // Only a stream that sent data has an acknowledgement, so its half
        // exists unless the stream was freed since, and then nothing is to
        // be released.
        let Some(stream) = self
            .send
            .get_mut(&frame.id)
            .and_then(|stream| stream.as_mut())
        else {
            return;
        };

        if stream.is_reset() {
            // A reset accounted for the stream's data when it was made.
            return;
        }
        let id = frame.id;
        let buffered = stream.pending.buffered();
        let finished = stream.ack(frame);
        self.buffered_data -= buffered - stream.pending.buffered();
        if !finished {
            // The stream is not finished, or may still send data again.
            return;
        }

        self.send.remove(&id);
        self.stream_freed(id, StreamHalf::Send);
        self.events.push_back(StreamEvent::Finished { id });
    }

    /// Queues the data of a lost STREAM frame to be sent again.
    pub(crate) fn retransmit(&mut self, frame: frame::StreamMeta) {
        let Some(stream) = self
            .send
            .get_mut(&frame.id)
            .and_then(|stream| stream.as_mut())
        else {
            // The loss of data on a closed stream asks for nothing.
            return;
        };
        if stream.is_reset() {
            return;
        }
        if !stream.is_pending() {
            self.pending.push_pending(frame.id, stream.priority);
        }
        stream.fin_pending |= frame.fin;
        stream.pending.retransmit(frame.offsets);
    }

    /// Takes a `MAX_STREAMS` frame raising the streams this endpoint may open
    /// in direction `dir` to `count`.
    ///
    /// # Errors
    ///
    /// `FRAME_ENCODING_ERROR` where `count` passes 2^60 (RFC 9000 section
    /// 19.11).
    pub(crate) fn received_max_streams(
        &mut self,
        dir: Dir,
        count: u64,
    ) -> Result<(), TransportError> {
        if count > MAX_STREAM_COUNT {
            return Err(TransportError::FRAME_ENCODING_ERROR(
                reason::STREAM_COUNT_UNREPRESENTABLE,
            ));
        }

        let current = &mut self.max[dir as usize];
        if count > *current {
            *current = count;
            self.events.push_back(StreamEvent::Available { dir });
        }

        Ok(())
    }

    /// Takes a `MAX_DATA` frame, the peer's limit of the connection's data.
    pub(crate) fn received_max_data(&mut self, limit: VarInt) {
        self.max_data = self.max_data.max(limit.into());
    }

    /// Takes a `MAX_STREAM_DATA` frame raising the limit of stream `id`'s
    /// data to `offset`.
    ///
    /// # Errors
    ///
    /// `STREAM_STATE_ERROR` where `id` names a stream this endpoint only
    /// receives on or has not opened, `STREAM_LIMIT_ERROR` where it names a
    /// stream the peer may not open (RFC 9000 section 19.10).
    pub(crate) fn received_max_stream_data(
        &mut self,
        id: StreamId,
        offset: u64,
    ) -> Result<(), TransportError> {
        if id.initiator() != self.side && id.dir() == Dir::Uni {
            return Err(TransportError::STREAM_STATE_ERROR(
                reason::MAX_STREAM_DATA_ON_RECEIVE_ONLY,
            ));
        }
        if id.dir() == Dir::Bi {
            // The frame opens no more streams than the peer may.
            self.validate_receive_id(id)?;
        }

        let write_limit = self.write_limit();
        let max_send_data = self.max_send_data(id);
        if let Some(stream) = self
            .send
            .get_mut(&id)
            .map(get_or_insert_send(max_send_data))
        {
            if stream.increase_max_data(offset) {
                if write_limit > 0 {
                    self.events.push_back(StreamEvent::Writable { id });
                } else if !stream.connection_blocked {
                    // Still blocked by the connection's window: on the list
                    // of the connection's blocked streams it is unblocked
                    // when that window opens.
                    stream.connection_blocked = true;
                    self.connection_blocked.push(id);
                }
            }
        } else if id.initiator() == self.side && self.is_local_unopened(id) {
            return Err(TransportError::STREAM_STATE_ERROR(
                reason::MAX_STREAM_DATA_UNOPENED,
            ));
        }

        self.on_stream_frame(false, id);
        Ok(())
    }

    /// The most data that may be written on the connection now.
    pub(crate) fn write_limit(&self) -> u64 {
        (self.max_data - self.data_sent)
            // The send window may have been lowered below `buffered_data`.
            .min(self.send_window.saturating_sub(self.buffered_data))
    }

    /// The next event of the streams for the application.
    pub(crate) fn poll(&mut self) -> Option<StreamEvent> {
        if let Some(dir) =
            Dir::iter().find(|&dir| mem::replace(&mut self.opened[dir as usize], false))
        {
            return Some(StreamEvent::Opened { dir });
        }

        if self.write_limit() > 0 {
            while let Some(id) = self.connection_blocked.pop() {
                let Some(stream) = self.send.get_mut(&id).and_then(|stream| stream.as_mut()) else {
                    continue;
                };

                debug_assert!(
                    stream.connection_blocked,
                    "a stream on the blocked list is marked blocked"
                );
                stream.connection_blocked = false;

                // A stream no longer worth a write, not even to learn of an
                // error, is not reported.
                if stream.is_writable() && stream.max_data > stream.offset() {
                    return Some(StreamEvent::Writable { id });
                }
            }
        }

        self.events.pop_front()
    }

    /// Queues `MAX_STREAMS` frames in `pending` where they are due, and
    /// returns whether any were.
    pub(crate) fn queue_max_stream_id(&mut self, pending: &mut Retransmits) -> bool {
        let mut queued = false;
        for dir in Dir::iter() {
            let difference = self.max_remote[dir as usize] - self.sent_max_remote[dir as usize];
            // An update is announced once an eighth of the window was used.
            if difference > self.max_concurrent_remote_count[dir as usize] / 8 {
                pending.max_stream_id[dir as usize] = true;
                queued = true;
            }
        }
        queued
    }

    /// Checks that the peer may send on stream `id`.
    ///
    /// # Errors
    ///
    /// `STREAM_STATE_ERROR` where `id` is a stream this endpoint only sends on
    /// or has not opened, `STREAM_LIMIT_ERROR` where it passes the peer's
    /// limit of streams (RFC 9000 sections 4.6 and 19.8).
    fn validate_receive_id(&self, id: StreamId) -> Result<(), TransportError> {
        if self.side == id.initiator() {
            match id.dir() {
                Dir::Uni => {
                    return Err(TransportError::STREAM_STATE_ERROR(
                        reason::SEND_ONLY_STREAM_NAMED,
                    ));
                }
                Dir::Bi if id.index() >= self.next[Dir::Bi as usize] => {
                    return Err(TransportError::STREAM_STATE_ERROR(
                        reason::UNOPENED_STREAM_NAMED,
                    ));
                }
                Dir::Bi => {}
            }
        } else {
            let limit = self.max_remote[id.dir() as usize];
            if id.index() >= limit {
                return Err(TransportError::STREAM_LIMIT_ERROR(""));
            }
        }
        Ok(())
    }

    /// Whether stream `id`, which this endpoint opens, has never been open.
    pub(crate) fn is_local_unopened(&self, id: StreamId) -> bool {
        id.index() >= self.next[id.dir() as usize]
    }

    /// Sets the number of streams the peer may have open at once in
    /// direction `dir`.
    pub(crate) fn set_max_concurrent(&mut self, dir: Dir, count: VarInt) {
        self.max_concurrent_remote_count[dir as usize] = count.into();
        self.ensure_remote_streams(dir);
    }

    /// The number of streams the peer may have open at once in direction
    /// `dir`.
    pub(crate) fn max_concurrent(&self, dir: Dir) -> u64 {
        self.allocated_remote_count[dir as usize]
    }

    /// Sets the most data this endpoint buffers to send.
    pub(crate) fn set_send_window(&mut self, send_window: u64) {
        self.send_window = send_window;
    }

    /// Sets the connection's receive window, and returns whether it grew; a
    /// smaller one takes effect as reads return credit.
    pub(crate) fn set_receive_window(&mut self, receive_window: VarInt) -> bool {
        let receive_window = receive_window.into();
        let mut expanded = false;
        if receive_window > self.receive_window {
            self.local_max_data = self
                .local_max_data
                .saturating_add(receive_window - self.receive_window);
            expanded = true;
        } else {
            let difference = self.receive_window - receive_window;
            self.receive_window_shrink_debt =
                self.receive_window_shrink_debt.saturating_add(difference);
        }
        self.receive_window = receive_window;
        expanded
    }

    /// Sets up stream `id`'s halves: both of a bidirectional stream, and of a
    /// unidirectional one the half this endpoint uses, which `remote` says is
    /// the peer's sending.
    pub(super) fn insert(&mut self, remote: bool, id: StreamId) {
        let bidirectional = id.dir() == Dir::Bi;
        if bidirectional || !remote {
            let previous = self.send.insert(id, None);
            debug_assert!(previous.is_none(), "a stream's send half is set up once");
        }
        if bidirectional || remote {
            let recv = self.free_recv.pop();
            let previous = self.recv.insert(id, recv);
            debug_assert!(
                previous.is_none(),
                "a stream's receiving half is set up once"
            );
        }
    }

    /// Returns `credits` to the connection's flow control, and returns
    /// whether a `MAX_DATA` frame is due at once: where the update is large
    /// enough to be worth one, until a frame queued holds back further ones.
    pub(super) fn add_read_credits(&mut self, credits: u64) -> ShouldTransmit {
        if credits > self.receive_window_shrink_debt {
            let net_credits = credits - self.receive_window_shrink_debt;
            self.local_max_data = self.local_max_data.saturating_add(net_credits);
            self.receive_window_shrink_debt = 0;
        } else {
            self.receive_window_shrink_debt -= credits;
        }

        if self.local_max_data > VarInt::MAX.into_inner() {
            return ShouldTransmit(false);
        }

        // An update is announced once it is an eighth of the window, so that
        // a larger window needs fewer.
        let difference = self.local_max_data - self.sent_max_data.into_inner();
        ShouldTransmit(difference >= (self.receive_window / 8))
    }

    /// Counts the removal of stream `id`'s `half`.
    pub(super) fn stream_freed(&mut self, id: StreamId, half: StreamHalf) {
        if id.initiator() != self.side {
            let fully_free = id.dir() == Dir::Uni
                || match half {
                    StreamHalf::Send => !self.recv.contains(&id),
                    StreamHalf::Recv => !self.send.contains(&id),
                };
            if fully_free {
                self.allocated_remote_count[id.dir() as usize] -= 1;
                self.ensure_remote_streams(id.dir());
            }
        }
        if half == StreamHalf::Send {
            self.send_streams -= 1;
        }
    }

    /// Keeps the receiving half `recv` of stream `id` for reuse, and counts
    /// its removal.
    pub(super) fn stream_recv_freed(&mut self, id: StreamId, recv: StreamRecv) {
        self.free_recv.push(recv.free(self.stream_receive_window));
        self.stream_freed(id, StreamHalf::Recv);
    }

    /// What the assemblers of its receiving halves hold, against the most
    /// each may hold for the stream window, and how many of them hold more
    /// than their own; and how many halves it keeps --
    /// open, ready for a stream the peer may open, or kept for reuse --
    /// against one for each stream the peer may have open at once and each
    /// bidirectional stream it opened itself.
    #[cfg(any(test, feature = "harness"))]
    pub(crate) fn held(&self) -> crate::harness::Held {
        let halves = self
            .recv
            .sorted()
            .into_iter()
            .filter_map(|(_, recv)| recv.as_ref())
            .chain(&self.free_recv);
        let mut held = crate::harness::Held::default();
        for recv in halves.map(StreamRecv::half) {
            let bytes = recv.assembler.held();
            let bound = recv.assembler.bound(self.stream_receive_window);
            held.bytes += bytes;
            held.bytes_bound += bound;
            held.over += usize::from(bytes > bound);
            held.halves += 1;
        }
        held.halves_bound = usize::try_from(
            self.max_concurrent_remote_count
                .iter()
                .sum::<u64>()
                .saturating_add(self.next[Dir::Bi as usize]),
        )
        .unwrap_or(usize::MAX);
        held
    }

    /// The peer's initial limit of the data of stream `id`.
    pub(super) fn max_send_data(&self, id: StreamId) -> VarInt {
        let remote = self.side != id.initiator();
        match id.dir() {
            Dir::Uni => self.initial_max_stream_data_uni,
            // The transport parameters name local and remote from the peer's
            // side.
            Dir::Bi if remote => self.initial_max_stream_data_bidi_local,
            Dir::Bi => self.initial_max_stream_data_bidi_remote,
        }
    }
}

/// The send half of a stream's slot, made with `max_data` where it is not.
pub(super) fn get_or_insert_send(
    max_data: VarInt,
) -> impl Fn(&mut Option<Box<Send>>) -> &mut Box<Send> {
    move |slot| slot.get_or_insert_with(|| Send::new(max_data))
}

/// The receiving half of a stream's slot, opened: a free one taken, or one
/// made whose peer may send `initial_max_data` bytes.
pub(super) fn get_or_insert_recv(
    initial_max_data: u64,
) -> impl FnMut(&mut Option<StreamRecv>) -> &mut Recv {
    move |slot| {
        let recv = match slot.take() {
            Some(stream) => stream.into_inner(),
            None => Box::new(Recv::new(initial_max_data)),
        };
        match slot.insert(StreamRecv::Open(recv)) {
            StreamRecv::Open(recv) | StreamRecv::Free(recv) => recv,
        }
    }
}

#[cfg(test)]
mod tests;
