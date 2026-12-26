// SPDX-License-Identifier: Apache-2.0
//
// From quinn-proto 0.11.19 (src/cid_queue.rs), under the MIT licence or the
// Apache License 2.0; its notice is in this crate's ATTRIBUTION.md. Adopted
// and changed for atomos as decision 0382 records.

//! The connection IDs a peer issued to this end (RFC 9000 section 5.1): a
//! window of the few this end may hold, the active one first, filled by
//! `NEW_CONNECTION_ID` frames in any order and emptied as IDs are retired.

use std::ops::Range;

use crate::{ConnectionId, ResetToken, frame::NewConnectionId};

/// A connection ID the peer issued and the stateless reset token that came
/// with it; the ID of the handshake has none.
type CidData = (ConnectionId, Option<ResetToken>);

/// The sliding window of the peer's connection IDs this end holds, the
/// active one first.
///
/// It may have gaps where `NEW_CONNECTION_ID` frames were lost or reordered.
#[derive(Debug)]
pub(crate) struct CidQueue {
    /// A ring of slots, the active ID's at `cursor`.
    buffer: [Option<CidData>; Self::LEN],
    /// The slot of the active ID.
    cursor: usize,
    /// The active ID, kept beside its slot so that there is always one to
    /// send to: the cursor moves only onto a slot that holds an ID, and
    /// this field moves with it.
    active: ConnectionId,
    /// The sequence number of the active ID, the lowest of those held.
    offset: u64,
}

impl CidQueue {
    /// The number of IDs the window holds, the active one included: the
    /// `active_connection_id_limit` this end announces.
    pub(crate) const LEN: usize = 5;

    /// A window holding the ID of the handshake alone, active, at sequence
    /// number 0.
    pub(crate) fn new(cid: ConnectionId) -> Self {
        let mut buffer = [None; Self::LEN];
        buffer[0] = Some((cid, None));
        Self {
            buffer,
            cursor: 0,
            active: cid,
            offset: 0,
        }
    }

    /// Takes in a `NEW_CONNECTION_ID` frame.
    ///
    /// Returns the sequence numbers it retired -- a non-empty range -- and
    /// the reset token of the new active ID, if it retired any. Its
    /// `retire_prior_to` is at most its `sequence`, as RFC 9000 section
    /// 19.15 requires and the frame reader holds: it refuses a frame that
    /// breaks it as `FRAME_ENCODING_ERROR` before any connection sees it.
    ///
    /// # Errors
    ///
    /// [`Unqueued::Retired`] for an ID below the active one, and
    /// [`Unqueued::ExceedsLimit`] for one beyond the window.
    pub(crate) fn insert(
        &mut self,
        cid: NewConnectionId,
    ) -> Result<Option<(Range<u64>, ResetToken)>, Unqueued> {
        // The new ID's place after the active one.
        let Some(index) = cid.sequence.checked_sub(self.offset) else {
            return Err(Unqueued::Retired);
        };

        let retired_count = cid.retire_prior_to.saturating_sub(self.offset);
        if index >= LEN_U64.saturating_add(retired_count) {
            return Err(Unqueued::ExceedsLimit);
        }

        // Discard the retired IDs, if any.
        for step in 0..retired_count.min(LEN_U64) {
            let slot = self.slot(step);
            self.buffer[slot] = None;
        }

        // Hold the new ID.
        let slot = self.slot(index);
        self.buffer[slot] = Some((cid.id, Some(cid.reset_token)));

        if retired_count == 0 {
            return Ok(None);
        }

        // The active ID was retired. The first ID held at or after
        // `retire_prior_to` becomes active -- at the latest the one just
        // held, as `retire_prior_to` is at most its sequence number -- and
        // every ID before it is retired. Only the handshake's ID, sequence 0
        // and retired now, lacks a reset token.
        self.cursor = self.slot(retired_count);
        let (step, active, token) = self
            .iter()
            .find_map(|(step, (id, token))| Some((step, id, token?)))
            .unwrap_or((index.saturating_sub(retired_count), cid.id, cid.reset_token));
        self.cursor = self.slot(step);
        self.active = active;
        let previous_offset = self.offset;
        self.offset = cid.retire_prior_to + step;
        // The IDs of (previous_offset + LEN)..self.offset are not retired
        // now: no NEW_CONNECTION_ID frame brought them yet, as the window
        // would have refused them. One that comes later, reordered, is
        // retired then. So a peer cannot make this end queue any number of
        // RETIRE_CONNECTION_ID frames.
        Ok(Some((
            previous_offset..self.offset.min(previous_offset + LEN_U64),
            token,
        )))
    }

    /// Moves to the next ID held, if there is one, and returns its reset
    /// token and the sequence numbers before it to retire, a non-empty
    /// range.
    pub(crate) fn next(&mut self) -> Option<(ResetToken, Range<u64>)> {
        // Every ID after the active one came with a NEW_CONNECTION_ID
        // frame, so with a reset token.
        let (step, active, token) = self
            .iter()
            .skip(1)
            .find_map(|(step, (id, token))| Some((step, id, token?)))?;
        self.buffer[self.cursor] = None;

        let previous_offset = self.offset;
        self.offset += step;
        self.cursor = self.slot(step);
        self.active = active;
        Some((token, previous_offset..self.offset))
    }

    /// The IDs held, the active one first, each with its distance from the
    /// active one.
    fn iter(&self) -> impl Iterator<Item = (u64, CidData)> + '_ {
        (0..LEN_U64).filter_map(move |step| self.buffer[self.slot(step)].map(|data| (step, data)))
    }

    /// The slot of the ID `step` places after the active one; the remainder
    /// of the division by `LEN`, below 5, fits any `usize`.
    fn slot(&self, step: u64) -> usize {
        (self.cursor + (step % LEN_U64) as usize) % Self::LEN
    }

    /// Replaces the ID of the handshake, which a server's first Initial
    /// sets; called only while it is still the active one.
    pub(crate) fn update_initial_cid(&mut self, cid: ConnectionId) {
        debug_assert_eq!(
            self.offset, 0,
            "the handshake's ID is replaced only while it is the active one"
        );
        self.buffer[self.cursor] = Some((cid, None));
        self.active = cid;
    }

    /// The active ID, the one this end sends to.
    pub(crate) fn active(&self) -> ConnectionId {
        self.active
    }

    /// The sequence number of the active ID.
    pub(crate) fn active_seq(&self) -> u64 {
        self.offset
    }
}

/// [`CidQueue::LEN`] as a sequence-number distance.
const LEN_U64: u64 = CidQueue::LEN as u64;

/// Why a `NEW_CONNECTION_ID` frame's ID was not taken into the window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Unqueued {
    /// The ID was retired already.
    Retired,
    /// The ID's sequence number lies beyond the window's leading edge.
    ExceedsLimit,
}

#[cfg(test)]
mod tests;
