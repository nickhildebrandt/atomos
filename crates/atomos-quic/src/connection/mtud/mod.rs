// SPDX-License-Identifier: Apache-2.0
//
// From quinn-proto 0.11.19 (src/connection/mtud.rs), under the MIT licence or
// the Apache License 2.0; its notice is in this crate's ATTRIBUTION.md.
// Adopted and changed for atomos as decision 0382 records.

//! Path MTU discovery for datagrams (RFC 8899, DPLPMTUD): a binary search
//! for the largest UDP payload a path carries, by probe packets, repeated
//! at an interval, and a black hole detector that falls back to the minimum
//! MTU where losses say the path's MTU has shrunk.

use std::cmp;

use crate::{Instant, MAX_UDP_PAYLOAD, MtuDiscoveryConfig, packet::SpaceId};

/// Datagram Packetization Layer Path MTU Discovery (RFC 8899) for one path.
///
/// [`MtuDiscoveryConfig`] says how it searches.
#[derive(Clone)]
pub(crate) struct MtuDiscovery {
    /// The MTU found for the path.
    current_mtu: u16,
    /// The state of the search, where discovery is on.
    state: Option<EnabledMtuDiscovery>,
    /// The state of the black hole detector.
    black_hole_detector: BlackHoleDetector,
}

impl MtuDiscovery {
    /// Discovery from `initial_plpmtu` upwards, falling back to `min_mtu` on
    /// a black hole; `peer_max_udp_payload_size` is the peer's transport
    /// parameter where it is known already, as on a path a connection
    /// migrates to.
    pub(crate) fn new(
        initial_plpmtu: u16,
        min_mtu: u16,
        peer_max_udp_payload_size: Option<u16>,
        config: MtuDiscoveryConfig,
    ) -> Self {
        let mut mtud = Self::with_state(
            initial_plpmtu,
            min_mtu,
            Some(EnabledMtuDiscovery::new(config)),
        );

        // On a path a connection migrates to, the transport parameters were
        // exchanged already and the peer's maximum is known.
        if let Some(peer_max_udp_payload_size) = peer_max_udp_payload_size {
            mtud.on_peer_max_udp_payload_size_received(peer_max_udp_payload_size);
        }

        mtud
    }

    /// No discovery: the MTU stays at `plpmtu`, but for a black hole, which
    /// still drops it to `min_mtu`.
    pub(crate) fn disabled(plpmtu: u16, min_mtu: u16) -> Self {
        Self::with_state(plpmtu, min_mtu, None)
    }

    fn with_state(current_mtu: u16, min_mtu: u16, state: Option<EnabledMtuDiscovery>) -> Self {
        Self {
            current_mtu,
            state,
            black_hole_detector: BlackHoleDetector::new(min_mtu),
        }
    }

    /// Starts over at `current_mtu`, as for a path that has changed: a
    /// search begins anew, under the peer's maximum where it is known, and
    /// the black hole detector forgets every loss.
    pub(super) fn reset(&mut self, current_mtu: u16, min_mtu: u16) {
        self.current_mtu = current_mtu;
        if let Some(state) = self.state.take() {
            self.state = Some(EnabledMtuDiscovery::new(state.config));
            self.on_peer_max_udp_payload_size_received(state.peer_max_udp_payload_size);
        }
        self.black_hole_detector = BlackHoleDetector::new(min_mtu);
    }

    /// The MTU found for the path.
    pub(crate) fn current_mtu(&self) -> u16 {
        self.current_mtu
    }

    /// The size of the MTU probe to send now, if any; `next_pn` is the
    /// packet number it would go in.
    pub(crate) fn poll_transmit(&mut self, now: Instant, next_pn: u64) -> Option<u16> {
        self.state
            .as_mut()
            .and_then(|state| state.poll_transmit(now, self.current_mtu, next_pn))
    }

    /// The peer's `max_udp_payload_size` transport parameter has come: the
    /// MTU and every later search stay at or below it.
    ///
    /// It comes with the handshake, before the connection is established
    /// and so before any probe; a search running none the less starts
    /// over, below the peer's maximum, rather than probe above it.
    pub(crate) fn on_peer_max_udp_payload_size_received(&mut self, peer_max_udp_payload_size: u16) {
        self.current_mtu = self.current_mtu.min(peer_max_udp_payload_size);

        if let Some(state) = self.state.as_mut() {
            // Black hole detection can end a search before the connection is
            // established, where the initial MTU is above the minimum; a
            // finished search stays finished until its time.
            if let Phase::Searching(_) = state.phase {
                state.phase = Phase::Initial;
            }
            state.peer_max_udp_payload_size = peer_max_udp_payload_size;
        }
    }

    /// The packet `pn` of `len` bytes in `space` was acknowledged; whether
    /// it was the MTU probe.
    pub(crate) fn on_acked(&mut self, space: SpaceId, pn: u64, len: u16) -> bool {
        // MTU probes are sent in the application data space alone.
        if space != SpaceId::Data {
            return false;
        }

        if let Some(new_mtu) = self
            .state
            .as_mut()
            .and_then(|state| state.on_probe_acked(pn))
        {
            self.current_mtu = new_mtu;

            self.black_hole_detector.on_probe_acked(pn, len);
            true
        } else {
            self.black_hole_detector.on_non_probe_acked(pn, len);
            false
        }
    }

    /// The packet number of the MTU probe in flight, if any.
    pub(crate) fn in_flight_mtu_probe(&self) -> Option<u64> {
        match &self.state {
            Some(EnabledMtuDiscovery {
                phase: Phase::Searching(search_state),
                ..
            }) => search_state.in_flight_probe,
            _ => None,
        }
    }

    /// The MTU probe in flight was lost.
    pub(crate) fn on_probe_lost(&mut self) {
        if let Some(state) = &mut self.state {
            state.on_probe_lost();
        }
    }

    /// The packet `pn` of `len` bytes, no probe, was lost.
    ///
    /// Once every loss is told, [`MtuDiscovery::black_hole_detected`] must
    /// be called, which ends the last loss burst and falls back to the
    /// minimum MTU where a black hole is found.
    pub(crate) fn on_non_probe_lost(&mut self, pn: u64, len: u16) {
        self.black_hole_detector.on_non_probe_lost(pn, len);
    }

    /// Whether a black hole was found.
    ///
    /// It ends the current loss burst. On a black hole the MTU falls back to
    /// the minimum, and a search waits for the black hole cooldown.
    pub(crate) fn black_hole_detected(&mut self, now: Instant) -> bool {
        if !self.black_hole_detector.black_hole_detected() {
            return false;
        }

        self.current_mtu = self.black_hole_detector.min_mtu;

        if let Some(state) = &mut self.state {
            state.on_black_hole_detected(now);
        }

        true
    }
}

/// The state of discovery that is switched on.
#[derive(Debug, Clone)]
struct EnabledMtuDiscovery {
    phase: Phase,
    peer_max_udp_payload_size: u16,
    config: MtuDiscoveryConfig,
}

impl EnabledMtuDiscovery {
    fn new(config: MtuDiscoveryConfig) -> Self {
        Self {
            phase: Phase::Initial,
            peer_max_udp_payload_size: MAX_UDP_PAYLOAD,
            config,
        }
    }

    /// The size of the MTU probe to send now, if any.
    fn poll_transmit(&mut self, now: Instant, current_mtu: u16, next_pn: u64) -> Option<u16> {
        let mut state = match self.phase {
            Phase::Searching(state) => state,
            Phase::Complete(next_mtud_activation) if now < next_mtud_activation => return None,
            // The first search starts, or the next is due.
            Phase::Initial | Phase::Complete(_) => {
                SearchState::new(current_mtu, self.peer_max_udp_payload_size, &self.config)
            }
        };
        let probe = state.poll_transmit(next_pn);
        // With no probe to send and none in flight, the search has ended.
        self.phase = if probe.is_none() && state.in_flight_probe.is_none() {
            Phase::Complete(now + self.config.interval)
        } else {
            Phase::Searching(state)
        };
        probe
    }

    /// A packet of [`SpaceId::Data`] was acknowledged: the new MTU, where it
    /// was the probe in flight.
    fn on_probe_acked(&mut self, pn: u64) -> Option<u16> {
        match &mut self.phase {
            Phase::Searching(state) if state.in_flight_probe == Some(pn) => {
                state.in_flight_probe = None;
                state.lost_probe_count = 0;
                Some(state.last_probed_mtu)
            }
            _ => None,
        }
    }

    /// The probe in flight was lost.
    fn on_probe_lost(&mut self) {
        // The search may have ended already, by a black hole.
        if let Phase::Searching(state) = &mut self.phase {
            state.in_flight_probe = None;
            state.lost_probe_count += 1;
        }
    }

    /// A black hole was found: the search stops, and the next waits for the
    /// cooldown.
    fn on_black_hole_detected(&mut self, now: Instant) {
        self.phase = Phase::Complete(now + self.config.black_hole_cooldown);
    }
}

/// Where discovery stands.
#[derive(Debug, Clone, Copy)]
enum Phase {
    /// No search has started yet.
    Initial,
    /// A search for a larger MTU is running.
    Searching(SearchState),
    /// The search ended; the next starts at this time.
    Complete(Instant),
}

/// One binary search for the path's MTU.
#[derive(Debug, Clone, Copy)]
struct SearchState {
    /// The search's lower bound.
    lower_bound: u16,
    /// The search's upper bound.
    upper_bound: u16,
    /// The smallest change between probes that keeps the search going.
    minimum_change: u16,
    /// The UDP payload size of the last probe.
    last_probed_mtu: u16,
    /// The packet number of the probe in flight, if any.
    in_flight_probe: Option<u64>,
    /// The probes of the current size lost.
    lost_probe_count: usize,
}

impl SearchState {
    /// A search from `lower_bound` up to the configuration's upper bound,
    /// both at most the peer's `max_udp_payload_size`.
    fn new(
        mut lower_bound: u16,
        peer_max_udp_payload_size: u16,
        config: &MtuDiscoveryConfig,
    ) -> Self {
        lower_bound = lower_bound.min(peer_max_udp_payload_size);
        let upper_bound = config
            .upper_bound
            .clamp(lower_bound, peer_max_udp_payload_size);

        Self {
            in_flight_probe: None,
            lost_probe_count: 0,
            lower_bound,
            upper_bound,
            minimum_change: config.minimum_change,
            // The lower bound counts as probed already.
            last_probed_mtu: lower_bound,
        }
    }

    /// The size of the probe to send now in packet `next_pn`, if any: none
    /// while a probe is in flight, and none once the search has ended.
    fn poll_transmit(&mut self, next_pn: u64) -> Option<u16> {
        // Nothing to do while a probe is in flight.
        if self.in_flight_probe.is_some() {
            return None;
        }

        // A lost probe is sent again, up to MAX_PROBE_RETRANSMITS times.
        if 0 < self.lost_probe_count && self.lost_probe_count < MAX_PROBE_RETRANSMITS {
            self.in_flight_probe = Some(next_pn);
            return Some(self.last_probed_mtu);
        }

        let last_probe_succeeded = self.lost_probe_count == 0;

        // The probe was lost MAX_PROBE_RETRANSMITS times: that size fails.
        if !last_probe_succeeded {
            self.lost_probe_count = 0;
        }

        let probe_udp_payload_size = self.next_mtu_to_probe(last_probe_succeeded)?;
        self.in_flight_probe = Some(next_pn);
        self.last_probed_mtu = probe_udp_payload_size;
        Some(probe_udp_payload_size)
    }

    /// The next size to probe, by binary search, or `None` where the search
    /// has ended.
    fn next_mtu_to_probe(&mut self, last_probe_succeeded: bool) -> Option<u16> {
        if last_probe_succeeded {
            self.lower_bound = self.last_probed_mtu;
        } else {
            self.upper_bound = self.last_probed_mtu.saturating_sub(1);
        }

        let next_mtu = u16::midpoint(self.lower_bound, self.upper_bound);

        // The search ends where the next step is too small...
        if next_mtu.abs_diff(self.last_probed_mtu) < self.minimum_change {
            // ...but for the upper bound itself, probed last where it lies far
            // enough away, as the search would never reach it otherwise.
            if self.upper_bound.saturating_sub(self.last_probed_mtu) >= self.minimum_change {
                return Some(self.upper_bound);
            }

            return None;
        }

        Some(next_mtu)
    }
}

/// Judges whether losses may mean the path's MTU has shrunk.
///
/// The heuristic reads the order the packets were sent in (their packet
/// numbers), their sizes, and which were lost.
///
/// Contiguous lost packets are first gathered into loss bursts, as packets
/// lost together were probably lost for one reason.
///
/// A loss burst is suspicious where it holds no packet (a) at or below the
/// minimum MTU or (b) at or below the size of a packet acknowledged later,
/// as a smaller MTU alone could explain it.
///
/// Once more than [`BLACK_HOLE_THRESHOLD`] loss bursts are suspicious, the
/// evidence for a black hole suffices.
#[derive(Clone)]
struct BlackHoleDetector {
    /// The loss bursts suspicious now.
    suspicious_loss_bursts: Vec<LossBurst>,
    /// The loss burst being gathered, if any.
    current_loss_burst: Option<CurrentLossBurst>,
    /// The packet number of the largest packet above `min_mtu` acknowledged
    /// later than any suspicious loss burst, if any.
    largest_post_loss_packet: u64,
    /// The larger of `min_mtu` and the size of `largest_post_loss_packet`;
    /// `min_mtu` where no larger packet was acknowledged since the latest
    /// loss burst.
    acked_mtu: u16,
    /// The UDP payload size every path is taken to carry.
    min_mtu: u16,
}

impl BlackHoleDetector {
    fn new(min_mtu: u16) -> Self {
        Self {
            suspicious_loss_bursts: Vec::with_capacity(BLACK_HOLE_THRESHOLD + 1),
            current_loss_burst: None,
            largest_post_loss_packet: 0,
            acked_mtu: min_mtu,
            min_mtu,
        }
    }

    fn on_probe_acked(&mut self, pn: u64, len: u16) {
        // A probe is larger than the MTU before it, so no earlier loss burst
        // is suspicious. At most one probe is in flight, so no two are
        // reordered.
        self.suspicious_loss_bursts.clear();
        self.acked_mtu = len;
        // This may go backwards, which is right: an acknowledgement means no
        // packet sent later was judged lost yet, and what counts is the
        // largest packet delivered later than a loss.
        self.largest_post_loss_packet = pn;
    }

    fn on_non_probe_acked(&mut self, pn: u64, len: u16) {
        if len < self.acked_mtu {
            // A larger packet came since the latest suspicious loss burst
            // already.
            return;
        }
        if len == self.acked_mtu {
            // Another delivery of the largest size since the latest
            // suspicious loss burst: it raises no `acked_mtu`, but no
            // smaller MTU explains a loss burst before it either, so it is
            // kept as the newest such delivery.
            self.largest_post_loss_packet = self.largest_post_loss_packet.max(pn);
            return;
        }
        self.acked_mtu = len;
        // This may go backwards, as `on_probe_acked` says.
        self.largest_post_loss_packet = pn;
        // Loss bursts of packets smaller than this one are no longer
        // suspicious.
        self.suspicious_loss_bursts
            .retain(|burst| burst.smallest_packet_size > len);
    }

    fn on_non_probe_lost(&mut self, pn: u64, len: u16) {
        // A loss burst is a run of consecutive packets declared lost: a gap
        // in the packet numbers starts a new one.
        let end_last_burst = self
            .current_loss_burst
            .as_ref()
            .is_some_and(|current| pn.checked_sub(current.latest_non_probe) != Some(1));

        if end_last_burst {
            self.finish_loss_burst();
        }

        self.current_loss_burst = Some(CurrentLossBurst {
            latest_non_probe: pn,
            smallest_packet_size: self
                .current_loss_burst
                .map_or(len, |prev| cmp::min(prev.smallest_packet_size, len)),
        });
    }

    fn black_hole_detected(&mut self) -> bool {
        self.finish_loss_burst();

        if self.suspicious_loss_bursts.len() <= BLACK_HOLE_THRESHOLD {
            return false;
        }

        self.suspicious_loss_bursts.clear();

        true
    }

    /// Ends the current loss burst, judging whether it was suspicious.
    fn finish_loss_burst(&mut self) {
        let Some(burst) = self.current_loss_burst.take() else {
            return;
        };
        // A loss burst holding a packet at or below the minimum MTU, or at
        // or below one delivered later, is not suspicious.
        if burst.smallest_packet_size <= self.min_mtu
            || (burst.latest_non_probe < self.largest_post_loss_packet
                && burst.smallest_packet_size <= self.acked_mtu)
        {
            return;
        }
        // The loss burst is suspicious.

        // A suspicious loss burst later than `largest_post_loss_packet`
        // invalidates it, which makes `acked_mtu` a cautious estimate.
        // Moving both to the largest packet acknowledged after this burst
        // would need the sizes of any number of recent acknowledgements, and
        // a false positive is safe.
        if burst.latest_non_probe > self.largest_post_loss_packet {
            self.acked_mtu = self.min_mtu;
        }

        let burst = LossBurst {
            smallest_packet_size: burst.smallest_packet_size,
        };

        if self.suspicious_loss_bursts.len() <= BLACK_HOLE_THRESHOLD {
            self.suspicious_loss_bursts.push(burst);
            return;
        }

        // To bound the memory, only the most suspicious loss bursts are
        // kept.
        let smallest = self
            .suspicious_loss_bursts
            .iter_mut()
            .min_by_key(|prev| prev.smallest_packet_size)
            .filter(|prev| prev.smallest_packet_size < burst.smallest_packet_size);
        if let Some(smallest) = smallest {
            *smallest = burst;
        }
    }
}

/// A loss burst judged suspicious.
#[derive(Clone, Copy)]
struct LossBurst {
    smallest_packet_size: u16,
}

/// The loss burst being gathered.
#[derive(Clone, Copy)]
struct CurrentLossBurst {
    smallest_packet_size: u16,
    latest_non_probe: u64,
}

/// The tries of one probe size, RFC 8899's `MAX_PROBES` (section 5.1.2).
const MAX_PROBE_RETRANSMITS: usize = 3;

/// The most suspicious loss bursts that do not yet mean a black hole.
const BLACK_HOLE_THRESHOLD: usize = 3;

#[cfg(test)]
mod tests;
