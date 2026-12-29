// SPDX-License-Identifier: Apache-2.0
//
// From quinn-proto 0.11.19 (src/connection/packet_crypto.rs), under the MIT
// licence or the Apache License 2.0; its notice is in this crate's
// ATTRIBUTION.md. Without 0-RTT, whose keys no end has.

//! Removing a packet's protection: its header's, then its body's under the
//! keys of its space and key phase (RFC 9001 sections 5 and 6).

use super::spaces::PacketSpace;
use crate::{
    Instant, RESET_TOKEN_SIZE, TransportError,
    crypto::{KeyPair, PacketKey},
    packet::{Packet, PartialDecode, SpaceId},
    token::ResetToken,
    transport_error::reason,
};

/// Removes header protection of a packet, or returns `None` if the packet was dropped
pub(super) fn unprotect_header(
    partial_decode: PartialDecode,
    spaces: &[PacketSpace; 3],
    stateless_reset_token: Option<ResetToken>,
) -> Option<UnprotectHeaderResult> {
    // No end has 0-RTT keys: a 0-RTT packet is dropped.
    if partial_decode.is_0rtt() {
        return None;
    }
    let header_crypto = match partial_decode.space() {
        Some(space) => Some(&spaces[space].crypto.as_ref()?.header.remote),
        // A packet without protection: a Retry or a Version Negotiation.
        None => None,
    };

    // A stateless reset ends with the token, after at least five bytes
    // that look like a short header (RFC 9000 section 10.3).
    let packet = partial_decode.data();
    // Compared as tokens are, in constant time (REQ-QUIC-10).
    let stateless_reset = packet.len() >= RESET_TOKEN_SIZE + 5
        && stateless_reset_token.is_some_and(|token| {
            packet
                .get(packet.len() - RESET_TOKEN_SIZE..)
                .and_then(|tail| <[u8; RESET_TOKEN_SIZE]>::try_from(tail).ok())
                .is_some_and(|tail| ResetToken::from(tail) == token)
        });

    match partial_decode.finish(header_crypto) {
        Ok(packet) => Some(UnprotectHeaderResult {
            packet: Some(packet),
            stateless_reset,
        }),
        Err(_) if stateless_reset => Some(UnprotectHeaderResult {
            packet: None,
            stateless_reset: true,
        }),
        Err(_) => None,
    }
}

/// A packet whose header protection is removed, and whether it is a
/// stateless reset.
pub(super) struct UnprotectHeaderResult {
    /// The packet with the now unprotected header (`None` in the case of stateless reset packets
    /// that fail to be decoded)
    pub(super) packet: Option<Packet>,
    /// Whether the packet was a stateless reset packet
    pub(super) stateless_reset: bool,
}

/// Decrypts a packet's body in-place
///
/// Answers its number and the key updates it shows, or nothing for a
/// packet without protection, a Retry or a Version Negotiation.
///
/// # Errors
///
/// `None` where the packet does not open under any key it may be under:
/// it is dropped. `PROTOCOL_VIOLATION` where it opens with reserved bits
/// set, and `KEY_UPDATE_ERROR` where the peer changes the key phase again
/// before the last change was acknowledged, or with an older packet
/// (RFC 9001 section 6.3).
pub(super) fn decrypt_packet_body(
    packet: &mut Packet,
    spaces: &[PacketSpace; 3],
    key_phase: bool,
    prev_crypto: Option<&PrevCrypto>,
    next_crypto: Option<&KeyPair<PacketKey>>,
) -> Result<Option<DecryptPacketResult>, Option<TransportError>> {
    if !packet.header.is_protected() {
        // Unprotected packets also don't have packet numbers
        return Ok(None);
    }
    let space = packet.header.space();
    let rx_packet = spaces[space].rx_packet;
    let number = packet.header.number().ok_or(None)?.expand(rx_packet + 1);
    let packet_key_phase = packet.header.key_phase();

    let mut crypto_update = false;
    let crypto = if packet_key_phase == key_phase || space != SpaceId::Data {
        // A packet of a space without keys was dropped as its header was
        // read (`unprotect_header`); one that comes all the same opens
        // under none.
        &spaces[space].crypto.as_ref().ok_or(None)?.packet.remote
    } else if let Some(prev) = prev_crypto.filter(|prev| {
        // Use the previous keys if this packet comes prior to acknowledgment of the
        // key update by the peer; otherwise, this must be a remotely-initiated key
        // update, so fall through to the final case.
        prev.end_packet.is_none_or(|(end, _)| number < end)
    }) {
        &prev.crypto.remote
    } else {
        // We're in the Data space with a key phase mismatch and either there is no locally
        // initiated key update or the locally initiated key update was acknowledged by a
        // lower-numbered packet. The key phase mismatch must therefore represent a new
        // remotely-initiated key update.
        crypto_update = true;
        &next_crypto.ok_or(None)?.remote
    };

    crypto
        .decrypt(number, &packet.header_data, &mut packet.payload)
        .map_err(|_| None)?;

    if !packet.reserved_bits_valid() {
        return Err(Some(TransportError::PROTOCOL_VIOLATION(
            reason::RESERVED_BITS,
        )));
    }

    let outgoing_key_update_acked =
        prev_crypto.is_some_and(|prev| prev.end_packet.is_none() && packet_key_phase == key_phase);

    // Validate incoming key update
    if crypto_update && (number <= rx_packet || prev_crypto.is_some_and(|prev| prev.update_unacked))
    {
        return Err(Some(TransportError::KEY_UPDATE_ERROR("")));
    }

    Ok(Some(DecryptPacketResult {
        number,
        outgoing_key_update_acked,
        incoming_key_update: crypto_update,
    }))
}

/// What opening a packet's body found: its number, and the key updates
/// it shows.
pub(super) struct DecryptPacketResult {
    /// The packet number
    pub(super) number: u64,
    /// Whether a locally initiated key update has been acknowledged by the peer
    pub(super) outgoing_key_update_acked: bool,
    /// Whether the peer has initiated a key update
    pub(super) incoming_key_update: bool,
}

/// The 1-RTT keys of the key phase before the current one, kept for the
/// packets still under them (RFC 9001 section 6.5).
pub(super) struct PrevCrypto {
    /// The keys used for the previous key phase, temporarily retained to decrypt packets sent by
    /// the peer prior to its own key update.
    pub(super) crypto: KeyPair<PacketKey>,
    /// The incoming packet that ends the interval for which these keys are applicable, and the time
    /// of its receipt.
    ///
    /// Incoming packets should be decrypted using these keys iff this is `None` or their packet
    /// number is lower. `None` indicates that we have not yet received a packet using newer keys,
    /// which implies that the update was locally initiated.
    pub(super) end_packet: Option<(u64, Instant)>,
    /// Whether the following key phase is from a remotely initiated update that we haven't acked
    pub(super) update_unacked: bool,
}
