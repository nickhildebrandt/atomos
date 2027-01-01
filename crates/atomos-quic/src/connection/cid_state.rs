// SPDX-License-Identifier: Apache-2.0

//! Follows `quinn-proto`: `src/connection/cid_state.rs`; tracing gone, an
//! ordered set in place of `FxHashSet`: it holds only this endpoint's own
//! sequence numbers, a few; the retirement of IDs by age gone.
//!
//! Maintain the state of local connection IDs: how many were issued, which
//! the peer has not retired, and the retire-prior-to value that asks the
//! peer to retire them (RFC 9000 section 5.1).

use std::collections::BTreeSet;

use crate::{TransportError, shared::IssuedCid, transport_error::reason};

/// Local connection ID management
pub(super) struct CidState {
    /// Number of local connection IDs that have been issued in `NEW_CONNECTION_ID` frames.
    issued: u64,
    /// Sequence numbers of local connection IDs not yet retired by the peer
    active_seq: BTreeSet<u64>,
    /// Sequence number to set in `retire_prior_to` field in `NEW_CONNECTION_ID` frame
    ///
    /// Always 0 outside the tests: this end asks the peer to retire none of
    /// its IDs. Only the tests move it (`assign_retire_seq`), acting as a
    /// peer that asks for retirement.
    retire_seq: u64,
    /// cid length used to decode short packet
    cid_len: usize,
}

impl CidState {
    /// The state of a connection whose first `issued` IDs -- those of its
    /// handshake -- are in use, each `cid_len` bytes long.
    pub(crate) fn new(cid_len: usize, issued: u64) -> Self {
        // Add sequence number of CIDs used in handshaking into tracking set
        let active_seq = (0..issued).collect();
        Self {
            issued,
            active_seq,
            retire_seq: 0,
            cid_len,
        }
    }

    /// Update cid state when `NewIdentifiers` event is received
    pub(crate) fn new_cids(&mut self, ids: &[IssuedCid]) {
        self.issued += ids.len() as u64;
        for issued in ids {
            self.active_seq.insert(issued.sequence);
        }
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
            return Err(TransportError::PROTOCOL_VIOLATION(reason::RETIRE_UNISSUED));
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

    /// Asks the peer to retire every identifier below `sequence`; returns how
    /// many identifiers that retires.
    #[cfg(test)]
    pub(crate) fn assign_retire_seq(&mut self, sequence: u64) -> u64 {
        let highest = self.active_seq.last().copied().unwrap_or(0);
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
