// SPDX-License-Identifier: Apache-2.0
//
// From quinn-proto 0.11.19 (src/connection/mod.rs, migration and connection
// IDs), under the MIT licence or the Apache License 2.0; its notice is in
// this crate's ATTRIBUTION.md. Adopted and changed for atomos as decision
// 0382 records: a challenge is drawn from the system's random source.

//! A connection's move to another path and the connection IDs it moves
//! with: the new path's validation begun with a challenge no one can
//! predict, the peer's next ID taken up to break linkability, and the first
//! IDs this end issues (RFC 9000 sections 5.1 and 9).

use std::{cmp, mem, net::SocketAddr};

use atomos_cryptography::random;

use super::{Connection, ConnectionSide, paths::PathData, randomness, timer::Timer};
use crate::{
    Instant, TransportError, packet::SpaceId, shared::EndpointEventInner, token::ResetToken,
};

impl Connection {
    /// Moves the connection to the path to `remote`, from which the peer
    /// sent a non-probing packet: the old path kept until the new one is
    /// validated, both challenged, and the congestion state carried over
    /// where only the port changed (RFC 9000 sections 9.3 and 9.4).
    ///
    /// # Errors
    ///
    /// `INTERNAL_ERROR` where the system's random source made no challenge.
    pub(super) fn migrate(
        &mut self,
        now: Instant,
        remote: SocketAddr,
    ) -> Result<(), TransportError> {
        // A peer must not predict a challenge (RFC 9000 section 8.2.1).
        let new_challenge = u64::from_le_bytes(randomness(random::public_array())?);
        let prev_challenge = u64::from_le_bytes(randomness(random::public_array())?);
        self.path_counter = self.path_counter.wrapping_add(1);
        // Reset rtt/congestion state for new path unless it looks like a NAT rebinding.
        // Note that the congestion window will not grow until validation terminates. Helps mitigate
        // amplification attacks performed by spoofing source addresses.
        let mut new_path = if remote.is_ipv4() && remote.ip() == self.path.remote.ip() {
            PathData::from_previous(remote, &self.path, self.path_counter, now)
        } else {
            let peer_max_udp_payload_size =
                u16::try_from(self.peer_params.max_udp_payload_size.into_inner())
                    .unwrap_or(u16::MAX);
            PathData::new(
                remote,
                self.allow_mtud,
                Some(peer_max_udp_payload_size),
                self.path_counter,
                now,
                &self.config,
            )
        };
        new_path.challenge = Some(new_challenge);
        new_path.challenge_pending = true;
        let prev_pto = self.pto(SpaceId::Data);

        let mut prev = mem::replace(&mut self.path, new_path);
        self.datagrams().drop_oversized();
        // Don't clobber the original path if the previous one hasn't been validated yet
        if prev.challenge.is_none() {
            prev.challenge = Some(prev_challenge);
            prev.challenge_pending = true;
            // We haven't updated the remote CID yet, this captures the remote CID we were using on
            // the previous path.
            self.prev_path = Some((self.rem_cids.active(), prev));
        }

        self.timers.set(
            Timer::PathValidation,
            now + 3 * cmp::max(self.pto(SpaceId::Data), prev_pto),
        );
        Ok(())
    }

    /// Switch to a previously unused remote connection ID, if possible
    pub(super) fn update_rem_cid(&mut self) {
        let Some((reset_token, retired)) = self.rem_cids.next() else {
            return;
        };

        // Retire the current remote CID and any CIDs we had to skip.
        self.spaces[SpaceId::Data]
            .pending
            .retire_cids
            .extend(retired);
        self.set_reset_token(reset_token);
    }

    /// Takes `reset_token` as the peer's stateless reset token of the ID
    /// now used, and tells the endpoint so that it knows a reset by it.
    pub(super) fn set_reset_token(&mut self, reset_token: ResetToken) {
        self.endpoint_events
            .push_back(EndpointEventInner::ResetToken(
                self.path.remote,
                reset_token,
            ));
        self.peer_params.stateless_reset_token = Some(reset_token);
    }

    /// Issue an initial set of connection IDs to the peer upon connection
    pub(super) fn issue_first_cids(&mut self, now: Instant) {
        // An atomos endpoint's own IDs are never empty
        // (`ConnectionIdGenerator::cid_len`), so it always has some to issue.
        // Subtract 1 to account for the CID we supplied while handshaking
        let mut count = self.peer_params.issue_cids_limit().saturating_sub(1);
        if let ConnectionSide::Server { server_config } = &self.side
            && server_config.has_preferred_address()
        {
            // We also sent a CID in the transport parameters
            count = count.saturating_sub(1);
        }
        self.endpoint_events
            .push_back(EndpointEventInner::NeedIdentifiers(now, count));
    }
}
