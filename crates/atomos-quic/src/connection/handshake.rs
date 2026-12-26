// SPDX-License-Identifier: Apache-2.0
//
// From quinn-proto 0.11.19 (src/connection/mod.rs, the handshake and the
// keys), under the MIT licence or the Apache License 2.0; its notice is in
// this crate's ATTRIBUTION.md. Adopted and changed for atomos as decision
// 0382 records: keys the provider could not make end the connection with
// INTERNAL_ERROR (REQ-QUIC-8), never a panic.

//! The cryptographic handshake and the keys of a connection: the CRYPTO
//! stream read and written at each encryption level, the keys of the next
//! level taken up and those of the last dropped, the peer's transport
//! parameters checked, and the 1-RTT key updates of RFC 9001 section 6.

use std::mem;

use bytes::Bytes;

use super::{
    Connection, ConnectionSide, Event, State, get_max_ack_delay, negotiate_max_idle_timeout,
    packet_crypto::{self, PrevCrypto},
    timer::Timer,
};
use crate::{
    Instant, TransportError,
    crypto::Keys,
    frame,
    packet::{Packet, SpaceId},
    transport_parameters::TransportParameters,
};

impl Connection {
    /// Takes the CRYPTO frame `crypto` of `space` into its stream and hands
    /// what is in order to the TLS session (RFC 9001 section 4).
    ///
    /// # Errors
    ///
    /// `PROTOCOL_VIOLATION` for new data at a level the handshake left,
    /// `CRYPTO_BUFFER_EXCEEDED` for data beyond the buffer or in too many
    /// pieces (RFC 9000 section 7.5), and the error the TLS session
    /// refuses the handshake with.
    pub(super) fn read_crypto(
        &mut self,
        space: SpaceId,
        crypto: &frame::Crypto,
    ) -> Result<(), TransportError> {
        let expected = if !self.state.is_handshake() {
            SpaceId::Data
        } else if self.highest_space == SpaceId::Initial {
            SpaceId::Initial
        } else {
            // Until the handshake is complete CRYPTO comes in Handshake packets:
            // atomos's TLS session makes the 1-RTT keys only once it is.
            SpaceId::Handshake
        };
        // We can't decrypt Handshake packets when highest_space is Initial, CRYPTO frames in 0-RTT
        // packets are illegal, and we don't process 1-RTT packets until the handshake is
        // complete. Therefore, we will never see CRYPTO data from a later-than-expected space.
        debug_assert!(space <= expected, "received out-of-order CRYPTO data");

        let end = crypto.offset + crypto.data.len() as u64;
        if space < expected && end > self.spaces[space].crypto_stream.bytes_read() {
            return Err(TransportError::PROTOCOL_VIOLATION(
                "new data at unexpected encryption level",
            ));
        }

        let space = &mut self.spaces[space];
        let max = end.saturating_sub(space.crypto_stream.bytes_read());
        if max > self.config.crypto_buffer_size as u64 {
            return Err(TransportError::CRYPTO_BUFFER_EXCEEDED(""));
        }

        // Any arrangement of the handshake's bytes within what is buffered
        // is held (REQ-QUIC-4): only its length is bounded, above.
        space.crypto_stream.insert(crypto.offset, &crypto.data);

        while let Some(chunk) = space.crypto_stream.read(usize::MAX, true) {
            if self.crypto.read_handshake(&chunk.bytes)? {
                self.events.push_back(Event::HandshakeDataReady);
            }
        }

        Ok(())
    }

    /// Queues what the TLS session has to send, at the level it writes
    /// at, and takes up the keys of each next level as the session makes
    /// them.
    ///
    /// # Errors
    ///
    /// `INTERNAL_ERROR` where the keys of the first key update could not be
    /// made.
    pub(super) fn write_crypto(&mut self) -> Result<(), TransportError> {
        loop {
            let space = self.highest_space;
            let mut outgoing = Vec::new();
            if let Some(crypto) = self.crypto.write_handshake(&mut outgoing) {
                // The session makes the keys of the Handshake level and then
                // of the 1-RTT level, once each, and none after
                // (`crypto::Session::write_handshake`).
                let next = if space == SpaceId::Initial {
                    SpaceId::Handshake
                } else {
                    SpaceId::Data
                };
                self.upgrade_crypto(next, crypto)?;
            }
            if outgoing.is_empty() {
                if space == self.highest_space {
                    break;
                }
                // Keys updated, check for more data to send
                continue;
            }
            let offset = self.spaces[space].crypto_offset;
            let outgoing = Bytes::from(outgoing);
            if let State::Handshake(ref mut handshake) = self.state
                && space == SpaceId::Initial
                && offset == 0
                && self.side.is_client()
            {
                handshake.client_hello = Some(outgoing.clone());
            }
            self.spaces[space].crypto_offset += outgoing.len() as u64;
            self.spaces[space].pending.crypto.push_back(frame::Crypto {
                offset,
                data: outgoing,
            });
        }
        Ok(())
    }

    /// Switch to stronger cryptography during handshake; with the 1-RTT
    /// keys, the keys of the first key update are made too.
    fn upgrade_crypto(&mut self, space: SpaceId, crypto: Keys) -> Result<(), TransportError> {
        debug_assert!(
            self.spaces[space].crypto.is_none(),
            "already reached packet space {space:?}"
        );
        if space == SpaceId::Data {
            // Precompute the first key update
            let next = self
                .crypto
                .next_1rtt_keys()
                .ok_or(TransportError::INTERNAL_ERROR(
                    "the keys of the first key update could not be made",
                ))?;
            self.next_crypto = Some(next);
        }

        self.spaces[space].crypto = Some(crypto);
        debug_assert!(space > self.highest_space);
        self.highest_space = space;
        Ok(())
    }

    /// Drops the keys of the Initial or Handshake space and what was sent
    /// under them (RFC 9001 section 4.9); a client's Retry token goes with
    /// the Initial keys.
    pub(super) fn discard_space(&mut self, now: Instant, space_id: SpaceId) {
        debug_assert_ne!(space_id, SpaceId::Data);
        if space_id == SpaceId::Initial {
            // No longer needed
            if let ConnectionSide::Client { token, .. } = &mut self.side {
                *token = Bytes::new();
            }
        }
        let space = &mut self.spaces[space_id];
        space.crypto = None;
        space.time_of_last_ack_eliciting_packet = None;
        space.loss_time = None;
        let sent_packets = mem::take(&mut space.sent_packets);
        for packet in sent_packets.into_values() {
            self.remove_in_flight(&packet);
        }
        self.set_loss_detection_timer(now);
    }

    /// Handle transport parameters received from the peer: the connection
    /// IDs they authenticate checked against those the handshake used
    /// (RFC 9000 section 7.3), then the parameters taken up.
    ///
    /// # Errors
    ///
    /// `TRANSPORT_PARAMETER_ERROR` where an ID the parameters name differs
    /// from the one used, or the preferred address's connection ID cannot
    /// be kept.
    #[expect(
        clippy::large_types_passed_by_value,
        reason = "the parameters are kept whole as the peer's; passed by reference they would be \
                  cloned there"
    )]
    pub(super) fn handle_peer_params(
        &mut self,
        params: TransportParameters,
    ) -> Result<(), TransportError> {
        if Some(self.orig_rem_cid) != params.initial_src_cid
            || (self.side.is_client()
                && (Some(self.initial_dst_cid) != params.original_dst_cid
                    || self.retry_src_cid != params.retry_src_cid))
        {
            return Err(TransportError::TRANSPORT_PARAMETER_ERROR(
                "CID authentication failure",
            ));
        }

        self.streams.set_params(&params);
        self.idle_timeout =
            negotiate_max_idle_timeout(self.config.max_idle_timeout, Some(params.max_idle_timeout));
        if let Some(ref info) = params.preferred_address {
            // The preferred address's ID is the first the peer issues past
            // its handshake's, so it is always one the queue keeps.
            let preferred = frame::NewConnectionId {
                sequence: 1,
                id: info.connection_id,
                reset_token: info.stateless_reset_token,
                retire_prior_to: 0,
            };
            let kept = self.rem_cids.insert(preferred);
            kept.map_err(|_| TransportError::TRANSPORT_PARAMETER_ERROR(UNKEPT_PREFERRED_ID))?;
        }
        self.ack_frequency.peer_max_ack_delay = get_max_ack_delay(&params);
        self.peer_params = params;
        self.path.mtud.on_peer_max_udp_payload_size_received(
            u16::try_from(self.peer_params.max_udp_payload_size.into_inner()).unwrap_or(u16::MAX),
        );

        Ok(())
    }

    /// Removes the protection of `packet`'s body under the keys of its
    /// space and key phase, and follows the key updates it shows: one of
    /// this end's acknowledged, or one of the peer's taken up (RFC 9001
    /// section 6). Answers its packet number, none for an unprotected
    /// packet.
    ///
    /// # Errors
    ///
    /// `None` where the packet does not open, to be dropped; the transport
    /// error that ends the connection where it opens but breaks the
    /// protocol, or the keys of a key update could not be made.
    pub(super) fn decrypt_packet(
        &mut self,
        now: Instant,
        packet: &mut Packet,
    ) -> Result<Option<u64>, Option<TransportError>> {
        let Some(result) = packet_crypto::decrypt_packet_body(
            packet,
            &self.spaces,
            self.key_phase,
            self.prev_crypto.as_ref(),
            self.next_crypto.as_ref(),
        )?
        else {
            return Ok(None);
        };

        if result.outgoing_key_update_acked
            && let Some(prev) = self.prev_crypto.as_mut()
        {
            prev.end_packet = Some((result.number, now));
            self.set_key_discard_timer(now, packet.header.space());
        }

        if result.incoming_key_update {
            self.update_keys(Some((result.number, now)), true)
                .map_err(Some)?;
            self.set_key_discard_timer(now, packet.header.space());
        }

        Ok(Some(result.number))
    }

    /// Sets the time the previous generation's keys are dropped at: three
    /// probe timeouts after `start`, when the packet that ends their use came
    /// (RFC 9001 section 6.5).
    fn set_key_discard_timer(&mut self, start: Instant, space: SpaceId) {
        self.timers
            .set(Timer::KeyDiscard, start + self.pto(space) * 3);
    }

    /// Moves to the next key phase: the keys made in advance current, the
    /// current kept for the packets still under them, and the generation
    /// after made in advance (RFC 9001 section 6.1).
    ///
    /// # Errors
    ///
    /// `INTERNAL_ERROR` where there are no 1-RTT keys yet or the next
    /// generation's could not be made (REQ-QUIC-8).
    pub(super) fn update_keys(
        &mut self,
        end_packet: Option<(u64, Instant)>,
        remote: bool,
    ) -> Result<(), TransportError> {
        // Generate keys for the key phase after the one we're switching to, store them in
        // `next_crypto`, make the contents of `next_crypto` current, and move the current keys into
        // `prev_crypto`. The 1-RTT keys and those of the next phase come
        // together (`upgrade_crypto`); without either, as without the new
        // ones, there is no next phase.
        let new = self.crypto.next_1rtt_keys();
        let (Some(current), Some(next), Some(new)) = (
            self.spaces[SpaceId::Data].crypto.as_mut(),
            self.next_crypto.as_mut(),
            new,
        ) else {
            return Err(TransportError::INTERNAL_ERROR(
                "the keys of the next key phase could not be made",
            ));
        };
        self.key_phase_size = new
            .local
            .confidentiality_limit()
            .saturating_sub(KEY_UPDATE_MARGIN);
        let old = mem::replace(&mut current.packet, mem::replace(next, new));
        self.spaces[SpaceId::Data].sent_with_keys = 0;
        self.prev_crypto = Some(PrevCrypto {
            crypto: old,
            end_packet,
            update_unacked: remote,
        });
        self.key_phase = !self.key_phase;
        Ok(())
    }
}

/// Why the peer's transport parameters are refused where the queue of its
/// IDs does not keep the one of its preferred address.
const UNKEPT_PREFERRED_ID: &str = "the preferred address's connection ID could not be kept";

/// Perform key updates this many packets before the AEAD confidentiality limit.
///
/// Chosen arbitrarily, intended to be large enough to prevent spurious connection loss.
const KEY_UPDATE_MARGIN: u64 = 10_000;
