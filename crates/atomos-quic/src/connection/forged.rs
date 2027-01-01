// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! What the tests and the fuzz targets' harness ask of a connection: a
//! packet of any frames, protected under its keys as a peer that breaks the
//! protocol would protect it, and what the connection holds of what its
//! peer sent, against the bounds its configuration sets. Compiled for the
//! tests and behind the feature `harness` alone, which no program enables
//! (`crate::harness`).

use super::{Connection, packet_builder::PacketBuilder, spaces::Retransmits};
use crate::{Instant, MIN_INITIAL_SIZE, cid_queue::CidQueue, harness::Held, packet::SpaceId};

impl Connection {
    /// One packet of `space` carrying `frames` as they are -- as many of
    /// their bytes as the packet has room for -- protected under this
    /// connection's keys as any packet it sends; `first_byte` is laid over
    /// its first byte before the protection, as a peer that sets reserved
    /// bits lays it. `None` where the space has no keys, or where they may
    /// protect no more packets.
    pub(crate) fn forged(
        &mut self,
        now: Instant,
        space: SpaceId,
        frames: &[u8],
        first_byte: u8,
    ) -> Option<Vec<u8>> {
        let mut buffer = Vec::new();
        let destination = self.rem_cids.active();
        let capacity = usize::from(self.path.current_mtu());
        let mut builder = PacketBuilder::new(
            now,
            space,
            destination,
            &mut buffer,
            capacity,
            0,
            true,
            self,
        )?;
        buffer[builder.partial_encode.start] |= first_byte;
        let room = builder.max_size.saturating_sub(buffer.len());
        buffer.extend_from_slice(&frames[..frames.len().min(room)]);
        if space == SpaceId::Initial {
            builder.pad_to(MIN_INITIAL_SIZE);
        }
        builder.finish(self, &mut buffer)?;
        Some(buffer)
    }

    /// What it holds of what its peer sent, against the bounds of its
    /// configuration: its streams' receiving halves (`StreamsState::held`)
    /// and the CRYPTO data of each of its three spaces -- the Initial's and
    /// the Handshake's a handshake's peer fills, the 1-RTT space's after
    /// it -- each held to its own bound for the cryptographic buffer
    /// ([`Held::over`]) as well as summed; and the sequence numbers
    /// of its peer's connection IDs queued to retire, within the queue's
    /// bound (RUSTSEC-2026-0339) and the IDs a server retires at once when
    /// it first leaves the client's first, at most a queue's length of them.
    pub(crate) fn held(&self) -> Held {
        let mut held = self.streams.held();
        let window = u64::try_from(self.config.crypto_buffer_size).unwrap_or(u64::MAX);
        for space in SpaceId::iter() {
            let crypto = &self.spaces[space].crypto_stream;
            let (bytes, bound) = (crypto.held(), crypto.bound(window));
            held.bytes += bytes;
            held.bytes_bound += bound;
            held.over += usize::from(bytes > bound);
        }
        held.retirements = self.spaces[SpaceId::Data].pending.retire_cids.len();
        held.retirements_bound = usize::try_from(Retransmits::MAX_PENDING_RETIRED_CIDS)
            .unwrap_or(usize::MAX)
            + CidQueue::LEN;
        held
    }

    /// The sequence numbers of its peer's connection IDs whose retirement
    /// is in flight -- sent, neither acknowledged nor found lost -- each
    /// with the number of the packet that carries it. A loss puts them back
    /// in the queue, which the queue's bound does not count -- congestion
    /// control bounds them.
    pub(crate) fn retirements_in_flight(&self) -> Vec<(u64, u64)> {
        self.spaces[SpaceId::Data]
            .sent_packets
            .iter()
            .filter_map(|(number, packet)| Some((*number, packet.retransmits.get()?)))
            .flat_map(|(number, retransmits)| {
                retransmits
                    .retire_cids
                    .iter()
                    .map(move |sequence| (number, *sequence))
            })
            .collect()
    }

    /// The sequence numbers of its peer's connection IDs queued to retire,
    /// in the order they were queued.
    pub(crate) fn retirements_queued(&self) -> &[u64] {
        &self.spaces[SpaceId::Data].pending.retire_cids
    }

    /// The numbers of the 1-RTT packets it sent that it still tracks, in
    /// order: those a peer's acknowledgement may name.
    #[cfg(test)]
    pub(crate) fn tracked(&self) -> Vec<u64> {
        self.spaces[SpaceId::Data]
            .sent_packets
            .keys()
            .copied()
            .collect()
    }
}
