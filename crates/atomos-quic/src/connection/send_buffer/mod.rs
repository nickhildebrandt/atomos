// SPDX-License-Identifier: Apache-2.0
//
// From quinn-proto 0.11.19 (src/connection/send_buffer.rs), under the MIT
// licence or the Apache License 2.0; its notice is in this crate's
// ATTRIBUTION.md. Adopted and changed for atomos as decision 0382 records.

//! The data a stream sends: what the application wrote, what has been sent,
//! what was lost and is to be sent again, and what the peer acknowledged
//! (RFC 9000 section 13.3, RFC 9002 section 6).

use std::collections::VecDeque;
use std::ops::Range;

use bytes::{Buf, Bytes};

use crate::VarInt;
use crate::range_set::RangeSet;

/// The data of one stream to send, kept until the peer acknowledges it.
#[derive(Debug, Default)]
pub(super) struct SendBuffer {
    /// The data the application wrote and the peer has not acknowledged,
    /// sent or not.
    unacked_segments: VecDeque<Bytes>,
    /// The bytes `unacked_segments` holds.
    unacked_length: usize,
    /// The acknowledged bytes cut from the first segment's view, which its
    /// allocation still holds.
    front_trimmed: usize,
    /// The offset after the last byte written: the end of `unacked_segments`.
    offset: u64,
    /// The first offset not sent yet, between the start of
    /// `unacked_segments` and `offset`.
    unsent: u64,
    /// The acknowledged ranges past the first unacknowledged byte, whose
    /// storage is kept until the bytes before them are acknowledged.
    acks: RangeSet,
    /// The ranges sent and declared lost, to be sent again.
    retransmits: RangeSet,
}

impl SendBuffer {
    /// An empty buffer at the stream's start.
    pub(super) fn new() -> Self {
        Self::default()
    }

    /// Appends `data`, written by the application, to the stream.
    pub(super) fn write(&mut self, data: Bytes) {
        self.unacked_length += data.len();
        self.offset += data.len() as u64;
        self.unacked_segments.push_back(data);
    }

    /// Takes the acknowledgement of the range `range`, and drops the data the
    /// peer has now acknowledged from the stream's first unacknowledged byte
    /// on.
    pub(super) fn ack(&mut self, mut range: Range<u64>) {
        // Only data still held counts.
        let base_offset = self.base_offset();
        range.start = range.start.clamp(base_offset, self.offset);
        range.end = range.end.clamp(base_offset, self.offset);

        self.acks.insert(range);

        while self.acks.min() == Some(self.base_offset())
            && let Some(prefix) = self.acks.pop_min()
        {
            let mut to_advance = usize::try_from(prefix.end - prefix.start)
                .unwrap_or(usize::MAX)
                .min(self.unacked_length);

            self.unacked_length -= to_advance;
            // The segments hold `unacked_length` bytes, so they last.
            while to_advance > 0
                && let Some(front) = self.unacked_segments.front_mut()
            {
                if front.len() <= to_advance {
                    to_advance -= front.len();
                    self.unacked_segments.pop_front();
                    self.front_trimmed = 0;

                    if self.unacked_segments.len() * 4 < self.unacked_segments.capacity() {
                        self.unacked_segments.shrink_to_fit();
                    }
                } else {
                    front.advance(to_advance);
                    self.front_trimmed += to_advance;
                    to_advance = 0;
                }
            }
        }
    }

    /// The next range to send, taken as sent: a lost range first, else new
    /// data; and whether the STREAM frame is to carry its length.
    ///
    /// `max_length` is the room for the frame's offset, length and data;
    /// the caller leaves room for the largest offset and length at least, 8
    /// bytes each. A frame that fills the room carries no length.
    pub(super) fn poll_transmit(&mut self, mut max_length: usize) -> (Range<u64>, bool) {
        debug_assert!(
            max_length >= 8 + 8,
            "the caller leaves room for the largest offset and length"
        );
        let mut encode_length = false;

        if let Some(range) = self.retransmits.pop_min() {
            // Data lost, sent again. With the offset known, so is its size; an
            // offset of 0 takes none.
            if range.start != 0 {
                max_length -= VarInt::encoded_size(range.start);
            }
            if range.end - range.start < max_length as u64 {
                encode_length = true;
                max_length -= 8;
            }

            let end = range
                .end
                .min((max_length as u64).saturating_add(range.start));
            if end != range.end {
                self.retransmits.insert(end..range.end);
            }
            return (range.start..end, encode_length);
        }

        // New data. With the offset known, so is its size; an offset of 0
        // takes none.
        if self.unsent != 0 {
            max_length -= VarInt::encoded_size(self.unsent);
        }
        if self.offset - self.unsent < max_length as u64 {
            encode_length = true;
            max_length -= 8;
        }

        let end = self
            .offset
            .min((max_length as u64).saturating_add(self.unsent));
        let result = self.unsent..end;
        self.unsent = end;
        (result, encode_length)
    }

    /// The data of `offsets`, or of a first part of it where it spans
    /// segments held apart: the caller asks again from where this ended.
    /// Empty where the buffer holds none of it.
    pub(super) fn get(&self, offsets: Range<u64>) -> &[u8] {
        let mut segment_offset = self.base_offset();
        for segment in &self.unacked_segments {
            let segment_end = segment_offset + segment.len() as u64;
            if offsets.start >= segment_offset && offsets.start < segment_end {
                let start = usize::try_from(offsets.start - segment_offset).unwrap_or(usize::MAX);
                let end = usize::try_from(offsets.end.saturating_sub(segment_offset))
                    .unwrap_or(usize::MAX)
                    .min(segment.len());
                return segment.get(start..end).unwrap_or_default();
            }
            segment_offset = segment_end;
        }

        &[]
    }

    /// Drops the data of a reset stream, keeping its final size for the
    /// `RESET_STREAM` frame.
    pub(super) fn discard(&mut self) {
        *self = Self {
            offset: self.offset,
            unsent: self.offset,
            ..Self::default()
        };
    }

    /// Queues the range `range`, sent and not acknowledged, to be sent again.
    pub(super) fn retransmit(&mut self, range: Range<u64>) {
        debug_assert!(range.end <= self.unsent, "unsent data can't be lost");
        self.retransmits.insert(range);
    }

    /// The offset the next write begins at.
    pub(super) fn offset(&self) -> u64 {
        self.offset
    }

    /// Whether the peer acknowledged everything sent.
    pub(super) fn is_fully_acked(&self) -> bool {
        self.unacked_length == 0
    }

    /// Whether there is data to send.
    ///
    /// Data sent and not acknowledged may remain where there is none.
    pub(super) fn has_unsent_data(&self) -> bool {
        self.unsent != self.offset || !self.retransmits.is_empty()
    }

    /// The bytes still held of the application's writes, acknowledged ones
    /// among them.
    pub(super) fn buffered(&self) -> u64 {
        (self.unacked_length + self.front_trimmed) as u64
    }

    /// The offset of the first byte held: the first not acknowledged.
    fn base_offset(&self) -> u64 {
        self.offset - self.unacked_length as u64
    }
}

#[cfg(test)]
mod tests;
