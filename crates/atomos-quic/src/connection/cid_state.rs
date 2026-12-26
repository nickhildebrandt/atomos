// SPDX-License-Identifier: Apache-2.0
//
// From quinn-proto 0.11.19 (src/connection/cid_state.rs), under the MIT
// licence or the Apache License 2.0; its notice is in this crate's
// ATTRIBUTION.md. Adopted and changed for atomos as decision 0382 records.

//! Maintain the state of local connection IDs: how many were issued, which
//! the peer has not retired, when each runs out of its lifetime, and the
//! retire-prior-to value that asks the peer to retire them (RFC 9000
//! section 5.1).

use std::collections::{HashSet, VecDeque};

use crate::{Duration, Instant, TransportError, shared::IssuedCid};

/// Local connection ID management
pub(super) struct CidState {
    /// Timestamp when issued cids should be retired
    retire_timestamp: VecDeque<CidTimestamp>,
    /// Number of local connection IDs that have been issued in `NEW_CONNECTION_ID` frames.
    issued: u64,
    /// Sequence numbers of local connection IDs not yet retired by the peer
    active_seq: HashSet<u64>,
    /// Sequence number the peer has already retired all CIDs below at our request via `retire_prior_to`
    prev_retire_seq: u64,
    /// Sequence number to set in `retire_prior_to` field in `NEW_CONNECTION_ID` frame
    retire_seq: u64,
    /// cid length used to decode short packet
    cid_len: usize,
    /// cid lifetime
    cid_lifetime: Option<Duration>,
}

impl CidState {
    /// The state of a connection whose first `issued` IDs -- those of its
    /// handshake -- are in use from `now`, each `cid_len` bytes long and
    /// retired after `cid_lifetime`, where one is set.
    pub(crate) fn new(
        cid_len: usize,
        cid_lifetime: Option<Duration>,
        now: Instant,
        issued: u64,
    ) -> Self {
        // Add sequence number of CIDs used in handshaking into tracking set
        let active_seq = (0..issued).collect();
        let mut this = Self {
            retire_timestamp: VecDeque::new(),
            issued,
            active_seq,
            prev_retire_seq: 0,
            retire_seq: 0,
            cid_len,
            cid_lifetime,
        };
        // Track lifetime of CIDs used in handshaking
        for sequence in 0..issued {
            this.track_lifetime(sequence, now);
        }
        this
    }

    /// Find the next timestamp when previously issued CID should be retired
    pub(crate) fn next_timeout(&mut self) -> Option<Instant> {
        self.retire_timestamp
            .front()
            .map(|retirement| retirement.timestamp)
    }

    /// Track the lifetime of issued cids in `retire_timestamp`
    fn track_lifetime(&mut self, new_cid_seq: u64, now: Instant) {
        let Some(lifetime) = self.cid_lifetime else {
            return;
        };

        // A lifetime past what the clock holds never runs out.
        let Some(expire_at) = now.checked_add(lifetime) else {
            return;
        };

        let last_record = self.retire_timestamp.back_mut();
        if let Some(last) = last_record {
            // Compare the timestamp with the last inserted record
            // Combine into a single batch if timestamp of current cid is same as the last record
            if expire_at == last.timestamp {
                debug_assert!(new_cid_seq > last.sequence);
                last.sequence = new_cid_seq;
                return;
            }
        }

        self.retire_timestamp.push_back(CidTimestamp {
            sequence: new_cid_seq,
            timestamp: expire_at,
        });
    }

    /// Update local CID state when previously issued CID is retired
    ///
    /// Return whether a new CID needs to be pushed that notifies remote peer to respond `RETIRE_CONNECTION_ID`
    pub(crate) fn on_cid_timeout(&mut self) -> bool {
        // Whether the peer hasn't retired all the CIDs we asked it to yet
        let unretired_ids_found = (self.prev_retire_seq..self.retire_seq)
            .any(|sequence| self.active_seq.contains(&sequence));

        let current_retire_prior_to = self.retire_seq;
        let next_retire_sequence = self
            .retire_timestamp
            .pop_front()
            .map(|retirement| retirement.sequence + 1);

        // According to RFC:
        // Endpoints SHOULD NOT issue updates of the Retire Prior To field
        // before receiving RETIRE_CONNECTION_ID frames that retire all
        // connection IDs indicated by the previous Retire Prior To value.
        // https://tools.ietf.org/html/draft-ietf-quic-transport-29#section-5.1.2
        if !unretired_ids_found {
            // All Cids are retired, `prev_retire_cid_seq` can be assigned to `retire_cid_seq`
            self.prev_retire_seq = self.retire_seq;
            // Advance `retire_seq` if next cid that needs to be retired exists
            if let Some(next_retire_prior_to) = next_retire_sequence {
                self.retire_seq = next_retire_prior_to;
            }
        }

        // Check if retirement of all CIDs that reach their lifetime is still needed
        // According to RFC:
        // An endpoint MUST NOT
        // provide more connection IDs than the peer's limit.  An endpoint MAY
        // send connection IDs that temporarily exceed a peer's limit if the
        // NEW_CONNECTION_ID frame also requires the retirement of any excess,
        // by including a sufficiently large value in the Retire Prior To field.
        //
        // If yes (return true), a new CID must be pushed with updated `retire_prior_to` field to remote peer.
        // If no (return false), it means CIDs that reach the end of lifetime have been retired already. Do not push a new CID in order to avoid violating above RFC.
        (current_retire_prior_to..self.retire_seq)
            .any(|sequence| self.active_seq.contains(&sequence))
    }

    /// Update cid state when `NewIdentifiers` event is received
    pub(crate) fn new_cids(&mut self, ids: &[IssuedCid], now: Instant) {
        // `ids` could be `None` once active_connection_id_limit is set to 1 by peer
        let Some(last_cid) = ids.last() else {
            return;
        };
        self.issued += ids.len() as u64;
        // Record the timestamp of CID with the largest seq number
        let sequence = last_cid.sequence;
        for issued in ids {
            self.active_seq.insert(issued.sequence);
        }
        self.track_lifetime(sequence, now);
    }

    /// Update `CidState` for receipt of a `RETIRE_CONNECTION_ID` frame
    ///
    /// Returns whether a new CID can be issued, or an error if the frame was illegal.
    pub(crate) fn on_cid_retirement(
        &mut self,
        sequence: u64,
        limit: u64,
    ) -> Result<bool, TransportError> {
        // An atomos endpoint's own IDs are never empty
        // (`ConnectionIdGenerator::cid_len`), so a peer may always retire
        // them (RFC 9000 section 19.16). The IDs issued are numbered from 0,
        // so `issued` itself names none; quinn-proto refused only those above
        // it.
        if sequence >= self.issued {
            return Err(TransportError::PROTOCOL_VIOLATION(
                "RETIRE_CONNECTION_ID for unissued sequence number",
            ));
        }
        self.active_seq.remove(&sequence);
        // Consider a scenario where peer A has active remote cid 0,1,2.
        // Peer B first send a NEW_CONNECTION_ID with cid 3 and retire_prior_to set to 1.
        // Peer A processes this NEW_CONNECTION_ID frame; update remote cid to 1,2,3
        // and meanwhile send a RETIRE_CONNECTION_ID to retire cid 0 to peer B.
        // If peer B doesn't check the cid limit here and send a new cid again, peer A will then face CONNECTION_ID_LIMIT_ERROR
        Ok(limit > self.active_seq.len() as u64)
    }

    /// Length of local Connection IDs
    pub(crate) fn cid_len(&self) -> usize {
        self.cid_len
    }

    /// The value for `retire_prior_to` field in `NEW_CONNECTION_ID` frame
    pub(crate) fn retire_prior_to(&self) -> u64 {
        self.retire_seq
    }

    /// The lowest and highest sequence numbers of the identifiers still active.
    #[cfg(test)]
    pub(crate) fn active_seq(&self) -> (u64, u64) {
        let lowest = self.active_seq.iter().copied().min().unwrap_or(u64::MAX);
        let highest = self.active_seq.iter().copied().max().unwrap_or(u64::MIN);
        (lowest, highest)
    }

    /// Asks the peer to retire every identifier below `sequence`; returns how
    /// many identifiers that retires.
    #[cfg(test)]
    pub(crate) fn assign_retire_seq(&mut self, sequence: u64) -> u64 {
        let highest = self.active_seq.iter().copied().max().unwrap_or(0);
        assert!(
            sequence <= highest + 1,
            "a test retires only identifiers that were issued"
        );
        let retired = sequence
            .checked_sub(self.retire_seq)
            .expect("a test never lowers retire_prior_to");
        self.retire_seq = sequence;
        retired
    }
}

/// Data structure that records when issued cids should be retired
#[derive(Clone, Copy, PartialEq, Eq)]
struct CidTimestamp {
    /// Highest cid sequence number created in a batch
    sequence: u64,
    /// Timestamp when cid needs to be retired
    timestamp: Instant,
}
