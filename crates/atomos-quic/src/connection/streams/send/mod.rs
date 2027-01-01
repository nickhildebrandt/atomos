// SPDX-License-Identifier: Apache-2.0

//! Follows `quinn-proto`: `src/connection/streams/send.rs`; a write taking a
//! slice in place of chunk sources, `stopped` and `priority` gone,
//! `WriteError` and `FinishError` named `Unwritten` and `Unfinished`.
//!
//! The send half of a stream: the data written to it, its flow-control
//! limit, and its states from open to finished or reset (RFC 9000 section
//! 3.1).

use bytes::Bytes;

use crate::connection::send_buffer::SendBuffer;
use crate::{VarInt, frame};

/// The send half of one stream.
#[derive(Debug)]
pub(super) struct Send {
    /// The stream's limit of data, set by the peer.
    pub(super) max_data: u64,
    /// Whether the stream is open, finished or reset.
    pub(super) state: SendState,
    /// The data written and not yet acknowledged.
    pub(super) pending: SendBuffer,
    /// The stream's priority: a higher one sends first.
    pub(super) priority: i32,
    /// Whether a frame with the FIN bit is due, even with no new data.
    pub(super) fin_pending: bool,
    /// Whether the stream is on the connection's list of blocked streams.
    pub(super) connection_blocked: bool,
    /// The `max_data` for which a `STREAM_DATA_BLOCKED` frame was queued
    /// last; a new frame waits until the peer raises the limit.
    pub(super) data_blocked_limit: Option<u64>,
    /// The code of the peer's `STOP_SENDING` frame, where one came.
    pub(super) stop_reason: Option<VarInt>,
}

impl Send {
    /// A send half the peer lets send `max_data` bytes.
    pub(super) fn new(max_data: VarInt) -> Box<Self> {
        Box::new(Self {
            max_data: max_data.into(),
            state: SendState::Ready,
            pending: SendBuffer::new(),
            priority: 0,
            fin_pending: false,
            connection_blocked: false,
            data_blocked_limit: None,
            stop_reason: None,
        })
    }

    /// Whether the stream has been reset.
    pub(super) fn is_reset(&self) -> bool {
        matches!(self.state, SendState::ResetSent)
    }

    /// Finishes the stream: a FIN is due.
    ///
    /// # Errors
    ///
    /// [`Unfinished::Stopped`] where the peer stopped the stream,
    /// [`Unfinished::ClosedStream`] where it was finished or reset already.
    pub(super) fn finish(&mut self) -> Result<(), Unfinished> {
        if let Some(error_code) = self.stop_reason {
            Err(Unfinished::Stopped(error_code))
        } else if self.state == SendState::Ready {
            self.state = SendState::DataSent {
                finish_acked: false,
            };
            self.fin_pending = true;
            Ok(())
        } else {
            Err(Unfinished::ClosedStream)
        }
    }

    /// Writes the first bytes of `data`, at most `limit` and the stream's
    /// own limit, and returns how many it took.
    ///
    /// # Errors
    ///
    /// [`Unwritten::ClosedStream`] where the stream is finished or reset,
    /// [`Unwritten::Stopped`] where the peer stopped it,
    /// [`Unwritten::Blocked`] where its limit takes nothing more.
    pub(super) fn write(&mut self, data: &[u8], limit: u64) -> Result<usize, Unwritten> {
        if !self.is_writable() {
            return Err(Unwritten::ClosedStream);
        }
        if let Some(error_code) = self.stop_reason {
            return Err(Unwritten::Stopped(error_code));
        }
        let budget = self.max_data.saturating_sub(self.pending.offset());
        if budget == 0 {
            return Err(Unwritten::Blocked);
        }
        let length =
            usize::try_from(limit.min(budget)).map_or(data.len(), |limit| limit.min(data.len()));
        // The bytes are copied only once it is known how many are taken.
        let (taken, _) = data.split_at(length);
        if !taken.is_empty() {
            self.pending.write(Bytes::copy_from_slice(taken));
        }
        Ok(length)
    }

    /// Resets the stream, as the application asked; the caller refuses a
    /// stream reset already.
    pub(super) fn reset(&mut self) {
        self.state = SendState::ResetSent;
        self.pending.discard();
        self.fin_pending = false;
    }

    /// Takes a `STOP_SENDING` frame with `error_code`, and returns whether it
    /// stopped the stream, which an earlier one may have done.
    pub(super) fn try_stop(&mut self, error_code: VarInt) -> bool {
        if self.stop_reason.is_none() {
            self.stop_reason = Some(error_code);
            true
        } else {
            false
        }
    }

    /// Takes the acknowledgement of a STREAM frame, and returns whether the
    /// stream is finished and all its data acknowledged.
    pub(super) fn ack(&mut self, frame: frame::StreamMeta) -> bool {
        self.pending.ack(frame.offsets);
        match &mut self.state {
            SendState::DataSent { finish_acked } => {
                *finish_acked |= frame.fin;
                *finish_acked && self.pending.is_fully_acked()
            }
            SendState::Ready | SendState::ResetSent => false,
        }
    }

    /// Raises the stream's limit to `offset`, and returns whether that
    /// unblocked it.
    pub(super) fn increase_max_data(&mut self, offset: u64) -> bool {
        if offset <= self.max_data || self.state != SendState::Ready {
            return false;
        }
        let was_blocked = self.pending.offset() == self.max_data;
        self.max_data = offset;
        was_blocked
    }

    /// The offset the next write begins at.
    pub(super) fn offset(&self) -> u64 {
        self.pending.offset()
    }

    /// Whether the stream has data or a FIN to send.
    pub(super) fn is_pending(&self) -> bool {
        self.pending.has_unsent_data() || self.fin_pending
    }

    /// Whether the stream takes writes.
    pub(super) fn is_writable(&self) -> bool {
        matches!(self.state, SendState::Ready)
    }
}

atomos_error::error! {
    /// Why a write to a stream took nothing.
    #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub enum Unwritten {
        /// The peer takes no more data now, or the connection is congested.
        ///
        /// Where the peer grants more credit, a
        /// [`StreamEvent::Writable`](crate::StreamEvent::Writable) says so, and
        /// the write may be tried again.
        #[error("the stream takes no more data until the peer grants more credit")]
        Blocked,
        /// The peer no longer takes data on the stream, which was reset by that;
        /// it can be neither written to nor finished. Carries the application's
        /// error code.
        #[error("the peer stopped the stream with application error code {0}")]
        Stopped(VarInt),
        /// The stream has not been opened, or was finished or reset already.
        #[error("the stream is not open: never opened, or finished or reset already")]
        ClosedStream,
    }
}

/// Where a send half stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum SendState {
    /// Sending new data.
    Ready,
    /// Finished: only sending data again that was lost.
    DataSent {
        /// Whether the frame with the FIN bit was acknowledged.
        finish_acked: bool,
    },
    /// Reset: a `RESET_STREAM` frame was sent.
    ResetSent,
}

atomos_error::error! {
    /// Why finishing a stream failed.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Unfinished {
        /// The peer no longer takes data on the stream; no
        /// [`StreamEvent::Finished`](crate::StreamEvent::Finished) follows.
        /// Carries the application's error code.
        #[error("the peer stopped the stream with application error code {0}")]
        Stopped(VarInt),
        /// The stream has not been opened, or was finished or reset already.
        #[error("the stream is not open: never opened, or finished or reset already")]
        ClosedStream,
    }
}

#[cfg(test)]
mod tests;
