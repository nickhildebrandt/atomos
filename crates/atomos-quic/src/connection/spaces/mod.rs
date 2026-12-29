// SPDX-License-Identifier: Apache-2.0
//
// From quinn-proto 0.11.19 (src/connection/spaces.rs), under the MIT licence
// or the Apache License 2.0; its notice is in this crate's ATTRIBUTION.md.
// Adopted and changed for atomos as decision 0382 records.

//! The packet number spaces (RFC 9000 section 12.3): each space's keys,
//! packets sent and not yet acknowledged, frames waiting to be sent again,
//! packet numbers received and acknowledgements owed, and the filter that
//! skips packet numbers against optimistic acknowledgements.

use std::{
    collections::{BTreeMap, HashSet, VecDeque},
    mem,
    ops::{Bound, Index, IndexMut, Range, RangeInclusive},
};

use atomos_cryptography::random;
use thiserror::Error;

use super::assembler::Assembler;
use crate::{
    Dir, Duration, Instant, StreamId, TransportError, VarInt, cid_queue::CidQueue,
    congestion::delivery, connection::StreamsState, crypto::Keys, frame, packet::SpaceId,
    range_set::ArrayRangeSet, shared::IssuedCid,
};

/// One packet number space: Initial, Handshake or application data.
pub(super) struct PacketSpace {
    pub(super) crypto: Option<Keys>,
    pub(super) dedup: Dedup,
    /// The highest packet number received.
    pub(super) rx_packet: u64,

    /// The frames to send.
    pub(super) pending: Retransmits,
    /// The packet numbers to acknowledge.
    pub(super) pending_acks: PendingAcks,

    /// The packet number of the next packet to send. In the application
    /// data space, [`PacketNumberFilter`] skips it now and then.
    pub(super) next_packet_number: u64,
    /// The largest packet number the peer acknowledged in an ACK frame.
    pub(super) largest_acked_packet: Option<u64>,
    pub(super) largest_acked_packet_sent: Instant,
    /// The highest-numbered ack-eliciting packet sent.
    pub(super) largest_ack_eliciting_sent: u64,
    /// The number of packets in `sent_packets` numbered above
    /// `largest_ack_eliciting_sent`.
    pub(super) unacked_non_ack_eliciting_tail: u64,
    /// The packets sent and neither acknowledged nor lost, in a B-tree for
    /// the ranges an acknowledgement and loss detection ask for.
    pub(super) sent_packets: BTreeMap<u64, SentPacket>,
    /// The ECN codepoints counted on the packets received.
    pub(super) ecn_counters: frame::EcnCounts,
    /// The ECN counts the peer reported last in an ACK frame.
    ///
    /// Updated and read with each acknowledgement of a new largest packet
    /// number. Kept per space, so that validation need not tell ECN
    /// bleaching from counts an acknowledgement in another space, handled
    /// just before, updated.
    pub(super) ecn_feedback: frame::EcnCounts,

    /// The incoming cryptographic handshake stream.
    pub(super) crypto_stream: Assembler,
    /// The offset reached in the outgoing cryptographic handshake stream.
    pub(super) crypto_offset: u64,

    /// When the latest ack-eliciting packet was sent.
    pub(super) time_of_last_ack_eliciting_packet: Option<Instant>,
    /// When the earliest packet sent in this space is declared lost by the
    /// time threshold; set only for packets numbered below one
    /// acknowledged.
    pub(super) loss_time: Option<Instant>,
    /// The number of tail loss probes to send.
    pub(super) loss_probes: u32,
    pub(super) ping_pending: bool,
    pub(super) immediate_ack_pending: bool,
    /// The number of packets sent in the current key phase.
    pub(super) sent_with_keys: u64,
}

impl PacketSpace {
    /// An empty space at `now`, without keys.
    pub(super) fn new(now: Instant) -> Self {
        Self {
            crypto: None,
            dedup: Dedup::new(),
            rx_packet: 0,

            pending: Retransmits::default(),
            pending_acks: PendingAcks::new(),

            next_packet_number: 0,
            largest_acked_packet: None,
            largest_acked_packet_sent: now,
            largest_ack_eliciting_sent: 0,
            unacked_non_ack_eliciting_tail: 0,
            sent_packets: BTreeMap::new(),
            ecn_counters: frame::EcnCounts::ZERO,
            ecn_feedback: frame::EcnCounts::ZERO,

            crypto_stream: Assembler::new(),
            crypto_offset: 0,

            time_of_last_ack_eliciting_packet: None,
            loss_time: None,
            loss_probes: 0,
            ping_pending: false,
            immediate_ack_pending: false,
            sent_with_keys: 0,
        }
    }

    /// Queues what a tail loss probe -- or a packet against the
    /// anti-amplification deadlock -- carries.
    ///
    /// A probe goes where an expected acknowledgement has not come. No
    /// packet is declared lost before an acknowledgement that should have
    /// named it, so where a run of packets at the tail, or their
    /// acknowledgements, are lost, that may take long. A probe asks for an
    /// acknowledgement, and is exempt from congestion control, so that a
    /// window filled with lost packets cannot deadlock.
    ///
    /// New data is sent first, as the best use of the bandwidth; failing
    /// it, the data of a packet in flight is sent again, to lower the odds
    /// of its loss; failing that -- most likely a client guarding against
    /// the deadlock -- a PING.
    pub(super) fn maybe_queue_probe(
        &mut self,
        request_immediate_ack: bool,
        streams: &StreamsState,
    ) {
        if self.loss_probes == 0 {
            return;
        }

        if request_immediate_ack {
            // The probe is to be acknowledged without delay: in the
            // application data space alone, and where the peer has the
            // acknowledgement frequency extension.
            self.immediate_ack_pending = true;
        }

        if !self.pending.is_empty(streams) {
            // Real data is waiting.
            return;
        }

        // The data of the oldest packet in flight goes again.
        for packet in self.sent_packets.values_mut() {
            if !packet.retransmits.is_empty(streams) {
                // Taken from the old packet, so that it is not sent a third
                // time even where this copy is acknowledged.
                self.pending |= mem::take(&mut packet.retransmits);
                return;
            }
        }

        // Nothing new and nothing to send again: a PING. Only rarely, in
        // the handshake, where the server is blocked by the
        // anti-amplification limit.
        if !self.immediate_ack_pending {
            self.ping_pending = true;
        }
    }

    /// The next packet number to send in this space.
    ///
    /// In the application data space the connection's
    /// [`PacketNumberFilter`] is asked instead.
    pub(super) fn get_tx_number(&mut self) -> u64 {
        // RFC 9000 section 12.3 ends a connection that would use packet
        // number 2^62; one packet a nanosecond would take 146 years to.
        assert!(
            self.next_packet_number < 2u64.pow(62),
            "a connection sends fewer than 2^62 packets in a space"
        );
        let x = self.next_packet_number;
        self.next_packet_number += 1;
        self.sent_with_keys += 1;
        x
    }

    /// What this space has to send: acknowledgements, and other frames.
    pub(super) fn can_send(&self, streams: &StreamsState) -> SendableFrames {
        let acks = self.pending_acks.can_send();
        let other =
            !self.pending.is_empty(streams) || self.ping_pending || self.immediate_ack_pending;

        SendableFrames { acks, other }
    }

    /// Validates the ECN counts of an acknowledgement of `newly_acked`
    /// packets (RFC 9000 section 13.4.2.1); whether they report congestion.
    ///
    /// # Errors
    ///
    /// The way the counts are inconsistent, where they are.
    pub(super) fn detect_ecn(
        &mut self,
        newly_acked: u64,
        ecn: frame::EcnCounts,
    ) -> Result<bool, EcnInconsistent> {
        let ect0_increase = ecn
            .ect0
            .checked_sub(self.ecn_feedback.ect0)
            .ok_or(EcnInconsistent::Ect0Regression)?;
        let ect1_increase = ecn
            .ect1
            .checked_sub(self.ecn_feedback.ect1)
            .ok_or(EcnInconsistent::Ect1Regression)?;
        let ce_increase = ecn
            .ce
            .checked_sub(self.ecn_feedback.ce)
            .ok_or(EcnInconsistent::CeRegression)?;
        let total_increase = ect0_increase
            .saturating_add(ect1_increase)
            .saturating_add(ce_increase);
        if total_increase < newly_acked {
            return Err(EcnInconsistent::Bleaching);
        }
        if ect0_increase.saturating_add(ce_increase) < newly_acked || ect1_increase != 0 {
            return Err(EcnInconsistent::Corruption);
        }
        // Where the increase exceeds the packets acknowledged (as when
        // acknowledgements are lost), the counts are taken over all the
        // same, so that no drift builds up. Where it equals them, the only
        // question is whether to count CE packets as CE or ECT(0): as CE is
        // more consistent and keeps the congestion check plain.
        self.ecn_feedback = ecn;
        Ok(ce_increase != 0)
    }

    /// Stops tracking the sent packet `number` and returns what was known
    /// of it, if it was tracked.
    pub(super) fn take(&mut self, number: u64) -> Option<SentPacket> {
        let packet = self.sent_packets.remove(&number)?;
        if !packet.ack_eliciting && number > self.largest_ack_eliciting_sent {
            self.unacked_non_ack_eliciting_tail =
                self.unacked_non_ack_eliciting_tail.saturating_sub(1);
        }
        Some(packet)
    }

    /// Tracks the sent packet `number`; returns a packet to forget, if any.
    pub(super) fn sent(&mut self, number: u64, packet: SentPacket) -> Option<SentPacket> {
        // State is kept for at most this many non-ack-eliciting packets sent
        // after the latest ack-eliciting one. Nothing guarantees they are
        // ever acknowledged, and none can be judged lost without an
        // acknowledgement; so that an application that receives but sends
        // nothing ack-eliciting for long keeps bounded memory, the oldest
        // are forgotten.
        const MAX_UNACKED_NON_ACK_ELICTING_TAIL: u64 = 1_000;

        let mut forgotten = None;
        if packet.ack_eliciting {
            self.unacked_non_ack_eliciting_tail = 0;
            self.largest_ack_eliciting_sent = number;
        } else if self.unacked_non_ack_eliciting_tail > MAX_UNACKED_NON_ACK_ELICTING_TAIL {
            let oldest_after_ack_eliciting = self
                .sent_packets
                .range((
                    Bound::Excluded(self.largest_ack_eliciting_sent),
                    Bound::Unbounded,
                ))
                .next()
                .map(|(&oldest, _)| oldest);
            // A non-ack-eliciting packet holds only PADDING, ACK and
            // CONNECTION_CLOSE frames (RFC 9000 section 12.4), which need
            // nothing on acknowledgement or loss but leaving the bytes in
            // flight where padded.
            if let Some(packet) =
                oldest_after_ack_eliciting.and_then(|oldest| self.sent_packets.remove(&oldest))
            {
                forgotten = Some(packet);
            } else {
                // The tail was taken some other way, as when a space is
                // discarded: the count starts again with this packet.
                self.unacked_non_ack_eliciting_tail = 1;
            }
        } else {
            self.unacked_non_ack_eliciting_tail += 1;
        }

        self.sent_packets.insert(number, packet);
        forgotten
    }

    /// Whether a packet of this space that counts towards congestion
    /// control is neither acknowledged nor lost yet.
    pub(super) fn has_in_flight(&self) -> bool {
        // Packets exempt from congestion control (of size 0) are few in
        // flight at a time, or congestion control would be of no use, so
        // this visits few before it knows.
        self.sent_packets.values().any(|x| x.size != 0)
    }
}

impl Index<SpaceId> for [PacketSpace; 3] {
    type Output = PacketSpace;
    fn index(&self, space: SpaceId) -> &PacketSpace {
        &self.as_ref()[space as usize]
    }
}

impl IndexMut<SpaceId> for [PacketSpace; 3] {
    fn index_mut(&mut self, space: SpaceId) -> &mut PacketSpace {
        &mut self.as_mut()[space as usize]
    }
}

/// How the ECN counts of an acknowledgement fail validation (RFC 9000
/// section 13.4.2.1): the path then gives ECN up.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub(super) enum EcnInconsistent {
    /// The ECT(0) count went down.
    #[error("peer ECT(0) count regression")]
    Ect0Regression,
    /// The ECT(1) count went down.
    #[error("peer ECT(1) count regression")]
    Ect1Regression,
    /// The CE count went down.
    #[error("peer CE count regression")]
    CeRegression,
    /// The counts grew by fewer than the packets acknowledged: the marks
    /// were cleared on the way.
    #[error("ECN bleaching")]
    Bleaching,
    /// The counts name ECT(1), which this end never sends, or too few
    /// ECT(0) and CE marks.
    #[error("ECN corruption")]
    Corruption,
}

/// One packet or more that may need to be sent again.
#[derive(Debug, Clone)]
pub(super) struct SentPacket {
    /// [`PathData::generation`](super::PathData::generation) of the path the
    /// packet was sent on.
    pub(super) path_generation: u64,
    /// When the packet was sent.
    pub(super) time_sent: Instant,
    /// The packet's bytes, QUIC's framing included but neither UDP's nor
    /// IP's; 0 where the packet does not count towards congestion control,
    /// as not in flight.
    pub(super) size: u16,
    /// What the path's delivery estimator noted when the packet was sent,
    /// where it counts towards congestion control.
    pub(super) delivery: Option<delivery::Mark>,
    /// Whether the packet asks for an acknowledgement.
    pub(super) ack_eliciting: bool,
    /// The largest packet number this packet acknowledged.
    pub(super) largest_acked: Option<u64>,
    /// The data to send again where the packet is lost, boxed so that a
    /// packet of ACK and STREAM frames alone, the usual kind, stays small.
    pub(super) retransmits: ThinRetransmits,
    /// What the packet's STREAM frames held; the data itself stays with the
    /// stream.
    pub(super) stream_frames: frame::StreamMetaVec,
}

/// The frames waiting to be sent, or sent again.
#[expect(
    clippy::struct_excessive_bools,
    reason = "each flag is one kind of frame RFC 9000 section 19 defines, waiting to be sent"
)]
#[derive(Debug, Clone, Default)]
pub(crate) struct Retransmits {
    pub(super) max_data: bool,
    pub(super) data_blocked: bool,
    pub(super) max_stream_id: [bool; 2],
    pub(super) reset_stream: Vec<(StreamId, VarInt)>,
    pub(super) stop_sending: Vec<frame::StopSending>,
    pub(super) max_stream_data: HashSet<StreamId>,
    pub(super) stream_data_blocked: HashSet<StreamId>,
    pub(super) crypto: VecDeque<frame::Crypto>,
    pub(super) new_cids: Vec<IssuedCid>,
    pub(super) retire_cids: Vec<u64>,
    pub(super) ack_frequency: bool,
    pub(super) handshake_done: bool,
}

impl Retransmits {
    /// Queues `RETIRE_CONNECTION_ID` frames for the sequence numbers `cids`.
    ///
    /// # Errors
    ///
    /// A `CONNECTION_ID_LIMIT_ERROR` where more would be queued than
    /// [`Self::MAX_PENDING_RETIRED_CIDS`].
    pub(super) fn retire_cids(&mut self, cids: Range<u64>) -> Result<(), TransportError> {
        // Frames in flight are not counted, as congestion control bounds
        // them.
        let num = cids.end.saturating_sub(cids.start);
        if (self.retire_cids.len() as u64).saturating_add(num) > Self::MAX_PENDING_RETIRED_CIDS {
            return Err(TransportError::CONNECTION_ID_LIMIT_ERROR(
                "queued too many retired CIDs",
            ));
        }

        self.retire_cids.extend(cids);
        Ok(())
    }

    /// Whether nothing waits to be sent that may be sent now.
    pub(super) fn is_empty(&self, streams: &StreamsState) -> bool {
        !self.max_data
            && (!self.data_blocked || !streams.can_send_data_blocked())
            && !self.max_stream_id.into_iter().any(|x| x)
            && self.reset_stream.is_empty()
            && self.stop_sending.is_empty()
            && self
                .max_stream_data
                .iter()
                .all(|&id| !streams.can_send_flow_control(id))
            && self
                .stream_data_blocked
                .iter()
                .all(|&id| streams.stream_data_blocked_limit(id).is_none())
            && self.crypto.is_empty()
            && self.new_cids.is_empty()
            && self.retire_cids.is_empty()
            && !self.ack_frequency
            && !self.handshake_done
    }

    /// The most sequence numbers queued to retire, so that a peer cannot
    /// make the queue grow without bound; generous, and somewhat arbitrary.
    const MAX_PENDING_RETIRED_CIDS: u64 = CidQueue::LEN as u64 * 10;
}

impl ::std::ops::BitOrAssign for Retransmits {
    fn bitor_assign(&mut self, rhs: Self) {
        // STREAM and CRYPTO data sent again goes before other data, which
        // shortens head-of-line blocking within a stream.
        self.max_data |= rhs.max_data;
        self.data_blocked |= rhs.data_blocked;
        for dir in Dir::iter() {
            self.max_stream_id[dir as usize] |= rhs.max_stream_id[dir as usize];
        }
        self.reset_stream.extend_from_slice(&rhs.reset_stream);
        self.stop_sending.extend_from_slice(&rhs.stop_sending);
        self.max_stream_data.extend(&rhs.max_stream_data);
        self.stream_data_blocked.extend(&rhs.stream_data_blocked);
        for crypto in rhs.crypto.into_iter().rev() {
            self.crypto.push_front(crypto);
        }
        self.new_cids.extend(&rhs.new_cids);
        self.retire_cids.extend(rhs.retire_cids);
        self.ack_frequency |= rhs.ack_frequency;
        self.handshake_done |= rhs.handshake_done;
    }
}

impl ::std::ops::BitOrAssign<ThinRetransmits> for Retransmits {
    fn bitor_assign(&mut self, rhs: ThinRetransmits) {
        if let Some(retransmits) = rhs.retransmits {
            self.bitor_assign(*retransmits);
        }
    }
}

/// [`Retransmits`] that takes memory only once something is in it.
#[derive(Debug, Clone, Default)]
pub(super) struct ThinRetransmits {
    retransmits: Option<Box<Retransmits>>,
}

impl ThinRetransmits {
    /// Whether nothing waits to be sent again.
    pub(super) fn is_empty(&self, streams: &StreamsState) -> bool {
        match &self.retransmits {
            Some(retransmits) => retransmits.is_empty(streams),
            None => true,
        }
    }

    /// What waits to be sent again, if anything.
    pub(super) fn get(&self) -> Option<&Retransmits> {
        self.retransmits.as_deref()
    }

    /// What waits to be sent again, to change; made where there is none
    /// yet.
    pub(super) fn get_or_create(&mut self) -> &mut Retransmits {
        self.retransmits.get_or_insert_with(Box::default)
    }
}

/// A sliding window of packet numbers received, against duplicates, as
/// RFC 4303 keeps one.
///
/// A bit field, each bit one packet number and the rightmost always set; a
/// set bit is a packet authenticated. Bits left of the window count as set.
///
/// ```text
/// ...xxxxxxxxx 1 0
///     ^        ^ ^
/// window highest next
/// ```
pub(super) struct Dedup {
    window: Window,
    /// The lowest packet number above every one authenticated.
    next: u64,
}

/// The bit field.
///
/// QUIC never uses a packet number twice, so it need only be wide enough
/// for packets reordered but still delivered in good time.
type Window = u128;

/// The number of packets [`Dedup`] tracks.
const WINDOW_SIZE: u64 = 1 + mem::size_of::<Window>() as u64 * 8;

/// The width of the bit field.
const BITFIELD_SIZE: u64 = mem::size_of::<Window>() as u64 * 8;

impl Dedup {
    /// An empty window at the start.
    pub(super) fn new() -> Self {
        Self { window: 0, next: 0 }
    }

    /// The highest packet number authenticated; 0 before any.
    fn highest(&self) -> u64 {
        self.next.saturating_sub(1)
    }

    /// Records a packet number newly authenticated; whether it may be a
    /// duplicate.
    pub(super) fn insert(&mut self, packet: u64) -> bool {
        if let Some(diff) = packet.checked_sub(self.next) {
            // Right of the window.
            self.window = ((self.window << 1) | 1)
                .checked_shl(u32::try_from(diff).unwrap_or(u32::MAX))
                .unwrap_or(0);
            self.next = packet + 1;
            false
        } else if self.highest() - packet < WINDOW_SIZE {
            // Within the window.
            if let Some(bit) = (self.highest() - packet).checked_sub(1) {
                // Below the highest.
                let mask = 1 << bit;
                let duplicate = self.window & mask != 0;
                self.window |= mask;
                duplicate
            } else {
                // The highest.
                true
            }
        } else {
            // Left of the window.
            true
        }
    }

    /// The smallest packet number missing between `lower_bound` and
    /// `upper_bound`, both received, if any.
    ///
    /// Bounds out of order, or above the highest packet number received,
    /// name no packet missing.
    fn smallest_missing_in_interval(&self, lower_bound: u64, upper_bound: u64) -> Option<u64> {
        if lower_bound > upper_bound || upper_bound > self.highest() {
            return None;
        }

        // Both bounds were received, so only the numbers between them are
        // looked at -- which also spares the highest, kept outside the bit
        // field, any logic of its own.
        let lower_bound = lower_bound.saturating_add(1);
        let upper_bound = upper_bound.saturating_sub(1);

        // Offsets count from the right. The highest packet is not in the
        // bit field, hence the 1 less.
        let start_offset = (self.highest() - upper_bound).max(1) - 1;
        if start_offset >= BITFIELD_SIZE {
            // The start lies left of the window, where every packet counts
            // as received.
            return None;
        }

        let end_offset_exclusive = self.highest().saturating_sub(lower_bound);

        // The range ends at the window's edge, as every packet before it
        // counts as received.
        let range_len = end_offset_exclusive
            .saturating_sub(start_offset)
            .min(BITFIELD_SIZE);
        if range_len == 0 {
            return None;
        }

        // The shift stays in bounds, as start_offset < BITFIELD_SIZE.
        let mask = if range_len == BITFIELD_SIZE {
            u128::MAX
        } else {
            ((1u128 << range_len) - 1) << start_offset
        };
        let gaps = !self.window & mask;

        let smallest_missing_offset = 128 - u64::from(gaps.leading_zeros());
        let smallest_missing_packet = self.highest() - smallest_missing_offset;

        if smallest_missing_packet <= upper_bound {
            Some(smallest_missing_packet)
        } else {
            None
        }
    }

    /// Whether any packet number between `lower_bound` and `upper_bound`,
    /// both received, is missing.
    fn missing_in_interval(&self, lower_bound: u64, upper_bound: u64) -> bool {
        self.smallest_missing_in_interval(lower_bound, upper_bound)
            .is_some()
    }
}

/// What a space has to send.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct SendableFrames {
    pub(super) acks: bool,
    pub(super) other: bool,
}

impl SendableFrames {
    /// Nothing to send.
    pub(super) fn empty() -> Self {
        Self {
            acks: false,
            other: false,
        }
    }

    /// Whether there is nothing to send.
    pub(super) fn is_empty(self) -> bool {
        !self.acks && !self.other
    }
}

/// The acknowledgements a space owes the peer, and when to send them.
#[derive(Debug)]
pub(super) struct PendingAcks {
    /// Whether to acknowledge at once, even in a packet of its own.
    ///
    /// Otherwise ACK frames go only with other data, or when the
    /// `max_ack_delay` timer fires.
    immediate_ack_required: bool,
    /// The ack-eliciting packets received since the last ACK frame was
    /// sent; once more than `ack_eliciting_threshold`, an acknowledgement
    /// is due at once.
    ack_eliciting_since_last_ack_sent: u64,
    non_ack_eliciting_since_last_ack_sent: u64,
    ack_eliciting_threshold: u64,
    /// How out-of-order ack-eliciting packets are answered:
    ///
    /// * `0`: nothing is done.
    /// * `1`: an acknowledgement goes at once for a packet out of order
    ///   by RFC 9000.
    /// * more: an acknowledgement goes at once for a packet out of order
    ///   by the acknowledgement frequency draft.
    reordering_threshold: u64,
    /// When the earliest ack-eliciting packet since the last
    /// acknowledgement came, from which `max_ack_delay` is counted.
    earliest_ack_eliciting_since_last_ack_sent: Option<Instant>,
    /// The packet numbers of ack-eliciting packets whose acknowledgement
    /// the peer has not confirmed.
    ranges: ArrayRangeSet,
    /// The packet of the largest packet number and when it came, for
    /// [`PendingAcks::ack_delay`].
    largest_packet: Option<(u64, Instant)>,
    /// The largest packet number of an ack-eliciting packet received.
    largest_ack_eliciting_packet: Option<u64>,
    /// The largest packet number acknowledged in an ACK frame sent.
    largest_acked: Option<u64>,
}

impl PendingAcks {
    fn new() -> Self {
        Self {
            immediate_ack_required: false,
            ack_eliciting_since_last_ack_sent: 0,
            non_ack_eliciting_since_last_ack_sent: 0,
            ack_eliciting_threshold: 1,
            reordering_threshold: 1,
            earliest_ack_eliciting_since_last_ack_sent: None,
            ranges: ArrayRangeSet::default(),
            largest_packet: None,
            largest_ack_eliciting_packet: None,
            largest_acked: None,
        }
    }

    /// Takes the thresholds an `ACK_FREQUENCY` frame sets.
    pub(super) fn set_ack_frequency_params(&mut self, frame: &frame::AckFrequency) {
        self.ack_eliciting_threshold = frame.ack_eliciting_threshold.into_inner();
        self.reordering_threshold = frame.reordering_threshold.into_inner();
    }

    /// Makes an acknowledgement due at once.
    pub(super) fn set_immediate_ack_required(&mut self) {
        self.immediate_ack_required = true;
    }

    /// The `max_ack_delay` timer fired: an acknowledgement is due at once
    /// where an ack-eliciting packet waits for one.
    pub(super) fn on_max_ack_delay_timeout(&mut self) {
        self.immediate_ack_required = self.ack_eliciting_since_last_ack_sent > 0;
    }

    /// When the `max_ack_delay` timer fires, if it runs; `None` also where
    /// the time lies beyond what an `Instant` holds.
    pub(super) fn max_ack_delay_timeout(&self, max_ack_delay: Duration) -> Option<Instant> {
        self.earliest_ack_eliciting_since_last_ack_sent
            .and_then(|earliest_unacked| earliest_unacked.checked_add(max_ack_delay))
    }

    /// Whether ACK frames may be sent, even in a packet of their own.
    pub(super) fn can_send(&self) -> bool {
        self.immediate_ack_required && !self.ranges.is_empty()
    }

    /// Whether ACK frames may go with other data.
    pub(super) fn can_send_with_other_frames(&self) -> bool {
        !self.ranges.is_empty()
    }

    /// The time since the packet of the largest packet number came.
    pub(super) fn ack_delay(&self, now: Instant) -> Duration {
        self.largest_packet
            .map_or(Duration::default(), |(_, received)| {
                now.saturating_duration_since(received)
            })
    }

    /// Takes in a packet received; whether the `max_ack_delay` timer is to
    /// be set.
    pub(super) fn packet_received(
        &mut self,
        now: Instant,
        packet_number: u64,
        ack_eliciting: bool,
        dedup: &Dedup,
    ) -> bool {
        if !ack_eliciting {
            self.non_ack_eliciting_since_last_ack_sent += 1;
            return false;
        }

        let prev_largest_ack_eliciting = self.largest_ack_eliciting_packet.unwrap_or(0);

        // The largest ack-eliciting packet.
        self.largest_ack_eliciting_packet = self
            .largest_ack_eliciting_packet
            .map(|pn| pn.max(packet_number))
            .or(Some(packet_number));

        // The ack-eliciting threshold.
        self.ack_eliciting_since_last_ack_sent += 1;
        self.immediate_ack_required |=
            self.ack_eliciting_since_last_ack_sent > self.ack_eliciting_threshold;

        // Packets out of order.
        self.immediate_ack_required |=
            self.is_out_of_order(packet_number, prev_largest_ack_eliciting, dedup);

        // The max_ack_delay timer, where it is to run.
        if self.earliest_ack_eliciting_since_last_ack_sent.is_none() && !self.can_send() {
            self.earliest_ack_eliciting_since_last_ack_sent = Some(now);
            return true;
        }

        false
    }

    fn is_out_of_order(
        &self,
        packet_number: u64,
        prev_largest_ack_eliciting: u64,
        dedup: &Dedup,
    ) -> bool {
        match self.reordering_threshold {
            0 => false,
            1 => {
                // RFC 9000 section 13.2.1.
                packet_number < prev_largest_ack_eliciting
                    || dedup.missing_in_interval(prev_largest_ack_eliciting, packet_number)
            }
            _ => {
                // The acknowledgement frequency draft, section 6.1: an
                // acknowledgement goes at once where it would let the
                // sender find a new loss.
                let Some((largest_acked, largest_unacked)) =
                    self.largest_acked.zip(self.largest_ack_eliciting_packet)
                else {
                    return false;
                };
                if self.reordering_threshold > largest_acked {
                    return false;
                }
                // The largest packet number that could be declared lost
                // without a new acknowledgement.
                let largest_reported = largest_acked - self.reordering_threshold + 1;
                let Some(smallest_missing_unreported) =
                    dedup.smallest_missing_in_interval(largest_reported, largest_unacked)
                else {
                    return false;
                };
                largest_unacked - smallest_missing_unreported >= self.reordering_threshold
            }
        }
    }

    /// ACK frames were sent: no further one is owed until more
    /// ack-eliciting packets come.
    pub(super) fn acks_sent(&mut self) {
        // The ACK frames sent may not have named every ack-eliciting packet
        // received -- where a packet had no room for all the ranges. For
        // simplicity they are taken to have: the ranges stay in
        // `self.ranges` and are likely acknowledged later anyway, and where
        // they are not, the peer sends their frames again, which costs a
        // little where it happens and spares code that would cost every
        // time.
        self.immediate_ack_required = false;
        self.ack_eliciting_since_last_ack_sent = 0;
        self.non_ack_eliciting_since_last_ack_sent = 0;
        self.earliest_ack_eliciting_since_last_ack_sent = None;
        self.largest_acked = self.largest_ack_eliciting_packet;
    }

    /// Adds a packet to acknowledge, received at `now`.
    pub(super) fn insert_one(&mut self, packet: u64, now: Instant) {
        self.ranges.insert_one(packet);

        if self.largest_packet.is_none_or(|(pn, _)| packet > pn) {
            self.largest_packet = Some((packet, now));
        }

        if self.ranges.len() > MAX_ACK_BLOCKS {
            self.ranges.pop_min();
        }
    }

    /// Forgets the packets numbered `max` or below, whose acknowledgement
    /// the peer confirmed.
    pub(super) fn subtract_below(&mut self, max: u64) {
        self.ranges.remove(0..max.saturating_add(1));
    }

    /// The ranges of packet numbers owed an acknowledgement.
    pub(super) fn ranges(&self) -> &ArrayRangeSet {
        &self.ranges
    }

    /// Makes an acknowledgement due where many non-ack-eliciting packets
    /// wait for one.
    ///
    /// Called just before a packet that is no probe is made, once it is
    /// settled one is sent.
    pub(super) fn maybe_ack_non_eliciting(&mut self) {
        // A packet goes anyway: after many non-ack-eliciting packets an ACK
        // rides along, so that the peer detects loss in good time even
        // where it sends nothing ack-eliciting. The threshold is somewhat
        // arbitrary.
        const LAZY_ACK_THRESHOLD: u64 = 10;
        if self.non_ack_eliciting_since_last_ack_sent > LAZY_ACK_THRESHOLD {
            self.immediate_ack_required = true;
        }
    }
}

/// A guard against [optimistic ACK attacks].
///
/// A malicious peer could start a large transfer and acknowledge packets it
/// never received, defeating congestion control and taking far more than
/// its share. Packet numbers are therefore skipped now and then, and an
/// acknowledgement of a skipped one is a transport error.
///
/// Numbers are skipped only in the application data space, where costly
/// transfers happen, and ever further apart, as a peer that behaved for
/// long is less likely and less able to do harm.
///
/// An acknowledgement of a packet number not yet sent is a transport error
/// too, but an attacker who knows the congestion controller could time a
/// false one to come after the packets it names are sent.
///
/// [optimistic ACK attacks]: https://www.rfc-editor.org/rfc/rfc9000.html#name-optimistic-ack-attack
pub(super) struct PacketNumberFilter {
    /// The next packet number to skip.
    next_skipped_packet_number: u64,
    /// The packet number skipped last.
    prev_skipped_packet_number: Option<u64>,
    /// The next packet number to skip is drawn from 2^n..2^(n+1).
    exponent: u32,
}

impl PacketNumberFilter {
    /// A filter that skips no packet number: a test's, which counts
    /// acknowledgements packet by packet.
    #[cfg(test)]
    pub(super) fn disabled() -> Self {
        Self {
            next_skipped_packet_number: u64::MAX,
            prev_skipped_packet_number: None,
            exponent: u32::MAX,
        }
    }

    /// A filter whose first skipped number is drawn from 0..64,
    /// unpredictably.
    ///
    /// # Errors
    ///
    /// Where the system's random source fails.
    pub(super) fn new() -> Result<Self, random::Unavailable> {
        let exponent = 6;
        Ok(Self {
            next_skipped_packet_number: unpredictable_below(1 << exponent)?,
            prev_skipped_packet_number: None,
            exponent,
        })
    }

    /// The packet number the next packet of `space` will have.
    pub(super) fn peek(&self, space: &PacketSpace) -> u64 {
        let n = space.next_packet_number;
        if n != self.next_skipped_packet_number {
            return n;
        }
        n + 1
    }

    /// The next packet number to send: the space's next, past one that is
    /// skipped, the next to skip then drawn from 2^n..2^(n+1), unpredictably.
    ///
    /// # Errors
    ///
    /// Where the system's random source fails.
    pub(super) fn allocate(&mut self, space: &mut PacketSpace) -> Result<u64, random::Unavailable> {
        let n = space.get_tx_number();
        if n != self.next_skipped_packet_number {
            return Ok(n);
        }
        self.prev_skipped_packet_number = Some(self.next_skipped_packet_number);
        let next_exponent = self.exponent.saturating_add(1);
        let low = 2u64.saturating_pow(self.exponent);
        let high = 2u64.saturating_pow(next_exponent);
        self.next_skipped_packet_number = low + unpredictable_below(high - low)?;
        self.exponent = next_exponent;
        Ok(space.get_tx_number())
    }

    /// Checks an acknowledged range of `space_id` against the number
    /// skipped last.
    ///
    /// # Errors
    ///
    /// A `PROTOCOL_VIOLATION` where the range names it, a packet never sent.
    pub(super) fn check_ack(
        &self,
        space_id: SpaceId,
        range: RangeInclusive<u64>,
    ) -> Result<(), TransportError> {
        if space_id == SpaceId::Data
            && self
                .prev_skipped_packet_number
                .is_some_and(|x| range.contains(&x))
        {
            return Err(TransportError::PROTOCOL_VIOLATION("unsent packet acked"));
        }
        Ok(())
    }
}

/// The most ACK ranges kept, so that every one always fits a packet of the
/// minimum MTU with room to spare.
const MAX_ACK_BLOCKS: usize = 64;

/// A number below `bound`, drawn from public randomness (a peer must not
/// predict which numbers are skipped); `bound` itself where it is 0. Drawn
/// from 64 bits, so that each value's chance is within 2^-64 of an equal
/// share for every bound a filter uses.
fn unpredictable_below(bound: u64) -> Result<u64, random::Unavailable> {
    let draw = u64::from_le_bytes(random::public_array()?);
    Ok(if bound == 0 { 0 } else { draw % bound })
}

#[cfg(test)]
mod tests;
